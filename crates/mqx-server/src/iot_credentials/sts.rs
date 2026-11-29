//! One operation against a fixed HTTPS STS origin. No proxy, redirects or credential chain.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    pin::Pin,
    time::Duration,
};

use bytes::Bytes;
use chrono::{DateTime, TimeDelta, Utc};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, StatusCode, Uri, body::Body, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use mqx_iot::{
    role_aliases::{self, Grant},
    sigv4::{self, Credential},
};
use openssl::{
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::store::X509StoreBuilder,
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use ring::rand::{SecureRandom, SystemRandom};
use roxmltree::{Document, Node, ParsingOptions};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_openssl::SslStream;

use super::{Failure, parse_authority};

const VERSION: &str = "2011-06-15";
const NAMESPACE: &str = "https://sts.amazonaws.com/doc/2011-06-15/";
const MAX_RESPONSE: usize = 64 * 1024;
const MAX_IN_FLIGHT: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileConfig {
    origin: String,
    region: String,
    ca_file: Option<PathBuf>,
    credentials: CredentialEnv,
    roles: Vec<Role>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialEnv {
    access_key_id_env: String,
    secret_access_key_env: String,
    session_token_env: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Role {
    role_alias: String,
    role_arn: String,
    durations_seconds: Vec<u32>,
}

pub(super) struct Client {
    host: String,
    port: u16,
    host_header: header::HeaderValue,
    region: String,
    credential: Credential,
    tls: SslConnector,
    roles: BTreeMap<String, BTreeMap<String, BTreeSet<u32>>>,
    in_flight: Semaphore,
}

impl Client {
    pub(super) fn load(config: FileConfig, directory: &Path) -> Result<Self, &'static str> {
        Self::load_with(config, directory, |name| std::env::var(name).ok())
    }

    pub(super) fn load_with(
        config: FileConfig,
        directory: &Path,
        read_env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, &'static str> {
        let origin = parse_origin(&config.origin).ok_or(
            "STS origin must be an exact HTTPS authority with no path, query, or user information",
        )?;
        if !valid_region(&config.region) {
            return Err("Invalid STS signing region");
        }
        let credential = config.credentials.read(read_env)?;
        let mut roles = BTreeMap::<String, BTreeMap<String, BTreeSet<u32>>>::new();
        for role in config.roles {
            if !role_aliases::valid_name(&role.role_alias)
                || !role_aliases::valid_role_arn(&role.role_arn)
                || role.durations_seconds.is_empty()
            {
                return Err(
                    "STS bindings require an exact role alias, IAM role ARN, and explicit allowed durations",
                );
            }
            let mut durations = BTreeSet::new();
            for duration in role.durations_seconds {
                if !role_aliases::valid_duration(duration)
                    || (credential.session_token.is_some() && duration > 3600)
                    || !durations.insert(duration)
                {
                    return Err(
                        "Invalid or duplicate STS role duration; source sessions are limited to 3600 seconds",
                    );
                }
            }
            if roles
                .entry(role.role_alias)
                .or_default()
                .insert(role.role_arn, durations)
                .is_some()
            {
                return Err("Duplicate STS role binding for the alias");
            }
        }
        if roles.is_empty() {
            return Err("STS role allowlist cannot be empty");
        }
        let mut tls = SslConnector::builder(SslMethod::tls_client())
            .map_err(|_| "Unable to initialize STS TLS trust")?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(|_| "Unable to set STS TLS version floor")?;
        if let Some(ca_file) = config.ca_file {
            let ca_file = directory.join(ca_file);
            let ca_file = ca_file
                .to_str()
                .filter(|path| !path.contains('\0'))
                .ok_or("Unable to load configured STS TLS CA file")?;
            let store = X509StoreBuilder::new()
                .map_err(|_| "Unable to initialize private STS TLS trust")?;
            tls.set_cert_store(store.build());
            tls.set_ca_file(ca_file)
                .map_err(|_| "Unable to load configured STS TLS CA file")?;
        }
        Ok(Self {
            host: origin.host,
            port: origin.port,
            host_header: origin.header,
            region: config.region,
            credential,
            tls: tls.build(),
            roles,
            in_flight: Semaphore::new(MAX_IN_FLIGHT),
        })
    }

    pub(super) fn signer_access_key(&self) -> &str {
        &self.credential.access_key
    }

    pub(super) async fn assume(&self, alias: &str, grant: &Grant) -> Result<Bytes, Failure> {
        if !self
            .roles
            .get(alias)
            .and_then(|roles| roles.get(&grant.role_arn))
            .is_some_and(|allowed| allowed.contains(&grant.duration_seconds))
        {
            return Err(Failure::Denied);
        }
        let _permit = self
            .in_flight
            .try_acquire()
            .map_err(|_| Failure::Unavailable)?;
        let session = session_name()?;
        let issued = Utc::now();
        let body = format!(
            "Action=AssumeRole&Version={VERSION}&RoleArn={}&RoleSessionName={session}&DurationSeconds={}",
            utf8_percent_encode(&grant.role_arn, NON_ALPHANUMERIC),
            grant.duration_seconds,
        );
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::HOST, self.host_header.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "text/xml")
            .header(header::CONNECTION, "close")
            .body(())
            .map_err(|_| Failure::Sts)?;
        sigv4::sign(
            &Method::POST,
            &Uri::from_static("/"),
            request.headers_mut(),
            body.as_bytes(),
            &self.credential,
            issued,
            &self.region,
            "sts",
        )
        .map_err(|_| Failure::Sts)?;
        let request = request.map(|()| Full::new(Bytes::from(body)));
        let xml = timeout(TIMEOUT, self.exchange(request))
            .await
            .map_err(|_| Failure::Timeout)??;
        decode(&xml, grant, &session, issued).ok_or(Failure::Sts)
    }

    async fn exchange(&self, request: Request<Full<Bytes>>) -> Result<Bytes, Failure> {
        let stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|_| Failure::Sts)?;
        let ssl = self
            .tls
            .configure()
            .and_then(|tls| tls.into_ssl(&self.host))
            .map_err(|_| Failure::Sts)?;
        let mut stream = SslStream::new(ssl, stream).map_err(|_| Failure::Sts)?;
        Pin::new(&mut stream)
            .connect()
            .await
            .map_err(|_| Failure::Sts)?;
        let (mut sender, connection) = http1::Builder::new()
            .max_headers(32)
            .max_buf_size(16 * 1024)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Failure::Sts)?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Failure::Sts)?;
            if response.status() != StatusCode::OK
                || response.headers().contains_key(header::CONTENT_ENCODING)
                || response.body().size_hint().lower() > MAX_RESPONSE as u64
            {
                // Do not expose provider headers, error bodies, or redirect Location.
                return Err(Failure::Sts);
            }
            Limited::new(response.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|_| Failure::Sts)
                .map(|data| data.to_bytes())
        };
        tokio::pin!(exchange);
        // Keep the transport in the deadline scope. Dropping it makes no retries.
        tokio::select! {
            biased;
            response = &mut exchange => response,
            _ = connection => exchange.await,
        }
    }
}

struct Origin {
    host: String,
    port: u16,
    header: header::HeaderValue,
}

fn parse_origin(origin: &str) -> Option<Origin> {
    if origin.len() > 512 || origin.contains(['?', '#', '@', '%', '\\']) {
        return None;
    }
    let uri = origin.parse::<Uri>().ok()?;
    if uri.scheme_str() != Some("https") || uri.path() != "/" {
        return None;
    }
    let authority = parse_authority(uri.authority()?.as_str())?;
    let host = authority.host().trim_matches(['[', ']']);
    if host.ends_with('.') {
        return None;
    }
    Some(Origin {
        header: header::HeaderValue::from_str(authority.as_str()).ok()?,
        port: authority.port_u16().unwrap_or(443),
        host: host.to_ascii_lowercase(),
    })
}

fn valid_region(region: &str) -> bool {
    region.len() <= 32
        && region.split('-').count() >= 3
        && region.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        && region
            .rsplit('-')
            .next()
            .is_some_and(|part| part.bytes().all(|b| b.is_ascii_digit()))
}

impl CredentialEnv {
    fn read(self, read_env: impl Fn(&str) -> Option<String>) -> Result<Credential, &'static str> {
        let invalid = "STS credentials require separate, explicitly named environment variables with valid values";
        let names = [&self.access_key_id_env, &self.secret_access_key_env];
        if names[0] == names[1]
            || names.into_iter().any(|name| !valid_env_name(name))
            || self
                .session_token_env
                .as_ref()
                .is_some_and(|name| !valid_env_name(name) || names.contains(&name))
        {
            return Err(invalid);
        }
        let access_key = read_env(&self.access_key_id_env)
            .filter(|value| valid_access_key(value))
            .ok_or(invalid)?;
        let secret_key = read_env(&self.secret_access_key_env)
            .filter(|value| valid_graphic(value, 4096))
            .ok_or(invalid)?;
        let session_token = self
            .session_token_env
            .as_deref()
            .map(|name| {
                read_env(name)
                    .filter(|value| valid_graphic(value, 4096))
                    .ok_or(invalid)
            })
            .transpose()?;
        Ok(Credential {
            access_key,
            secret_key,
            session_token,
        })
    }
}

fn valid_env_name(name: &str) -> bool {
    name.len() <= 128
        && name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_access_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn valid_graphic(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn session_name() -> Result<String, Failure> {
    use std::fmt::Write;

    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Failure::Unavailable)?;
    let mut name = String::with_capacity(41);
    name.push_str("mqx-cert-");
    for byte in nonce {
        write!(&mut name, "{byte:02x}").expect("writing to String");
    }
    Ok(name)
}

#[derive(Serialize)]
struct Envelope<'a> {
    credentials: TemporaryCredentials<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TemporaryCredentials<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: &'a str,
    expiration: &'a str,
}

fn decode(body: &[u8], grant: &Grant, session: &str, issued: DateTime<Utc>) -> Option<Bytes> {
    let xml = std::str::from_utf8(body).ok()?;
    if xml.contains("<!DOCTYPE") {
        return None;
    }
    let document = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 128,
            entity_resolver: None,
        },
    )
    .ok()?;
    let root = document.root_element();
    if !root.has_tag_name((NAMESPACE, "AssumeRoleResponse")) {
        return None;
    }
    let result = child(root, "AssumeRoleResult")?;
    check_assumed_role(
        text(child(result, "AssumedRoleUser")?, "Arn")?,
        &grant.role_arn,
        session,
    )?;
    let credentials = child(result, "Credentials")?;
    let key = text(credentials, "AccessKeyId")?;
    let secret = text(credentials, "SecretAccessKey")?;
    let token = text(credentials, "SessionToken")?;
    let expiration = text(credentials, "Expiration")?;
    let expires_at = DateTime::parse_from_rfc3339(expiration).ok()?;
    // Bound the time reported by STS as well as the request duration. Allow clock skew
    // and the bounded network transit, but never return an already expired credential.
    if !valid_access_key(key)
        || !valid_graphic(secret, 4096)
        || !valid_graphic(token, 32 * 1024)
        || expires_at <= Utc::now()
        || expires_at > issued + TimeDelta::seconds(i64::from(grant.duration_seconds) + 30)
    {
        return None;
    }
    serde_json::to_vec(&Envelope {
        credentials: TemporaryCredentials {
            access_key_id: key,
            secret_access_key: secret,
            session_token: token,
            expiration,
        },
    })
    .ok()
    .map(Bytes::from)
}

fn check_assumed_role(arn: &str, role: &str, session: &str) -> Option<()> {
    let (partition, rest) = role.strip_prefix("arn:")?.split_once(":iam::")?;
    let (account, path) = rest.split_once(":role/")?;
    let name = path.rsplit('/').next()?;
    let arn = arn
        .strip_prefix("arn:")?
        .strip_prefix(partition)?
        .strip_prefix(":sts::")?;
    let resource = arn.strip_prefix(account)?.strip_prefix(":assumed-role/")?;
    (resource.split_once('/')? == (name, session)).then_some(())
}

fn child<'a, 'input>(parent: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    let mut children = parent
        .children()
        .filter(|node| node.has_tag_name((NAMESPACE, name)));
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

fn text<'a>(parent: Node<'a, '_>, name: &str) -> Option<&'a str> {
    let child = child(parent, name)?;
    let mut nodes = child.children();
    let node = nodes.next().filter(Node::is_text)?;
    nodes.next().is_none().then(|| node.text()).flatten()
}
