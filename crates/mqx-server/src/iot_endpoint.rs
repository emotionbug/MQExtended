#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    convert::Infallible,
    fs::OpenOptions,
    io::{self, Read},
    net::{Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, Uri,
    body::{Body as _, Incoming},
    header,
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use mqx_broker::Broker;
use mqx_iot::{Response as IotResponse, certificates, domains, sigv4};
use percent_encoding::percent_decode_str;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::json;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::{JoinSet, spawn_blocking},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::{
    ListenerConfig, ListenerProtocol, ServerError, TlsConfig,
    iot_authorizer::{self, HttpConnection},
    iot_certificate_provider, iot_credentials,
    iot_destinations::{self, Destinations},
    iot_domains::{self, BoundHttpsDomain, FileHttpsDomain, HttpsDomain},
    iot_providers::{ProviderError, Providers, ProvidersConfig},
    tls::{ListenerAcceptor, acceptor_for},
};

const CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_BODY: usize = 128 * 1024;
const MAX_CONNECTIONS: usize = 128;
const MAX_CERTIFICATE_WORK: usize = 4;
const TLS_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const BROKER_TIMEOUT: Duration = Duration::from_secs(10);
// Direct delivery can wait up to 15 seconds for PUBACK after commit.
const DIRECT_MESSAGE_TIMEOUT: Duration = Duration::from_secs(25);
// Leave time to write the response after headers, body, and direct delivery.
const HTTP_TIMEOUT: Duration = Duration::from_secs(45);

type Ready = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    bind: SocketAddr,
    certfile: PathBuf,
    keyfile: PathBuf,
    endpoint_address: String,
    region: String,
    account: String,
    credentials: Vec<FileCredential>,
    ca: Option<FileCa>,
    fleet_provisioning: Option<mqx_iot::provisioning::Settings>,
    connectors: Option<serde_json::Value>,
    providers: Option<ProvidersConfig>,
    credentials_provider: Option<iot_credentials::FileConfig>,
    destinations: Option<iot_destinations::FileConfig>,
    authorizer_lambda: Option<iot_authorizer::FileConfig>,
    certificate_provider_lambda: Option<iot_certificate_provider::FileConfig>,
    #[serde(default)]
    https_domains: Vec<FileHttpsDomain>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCa {
    certfile: PathBuf,
    keyfile: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCredential {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    policy_target: Option<String>,
    #[serde(default)]
    allow_wss: bool,
    #[serde(default)]
    allow: Vec<Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    action: String,
    resource: String,
    #[serde(default)]
    include_socket_information: bool,
}

struct Principal {
    credential: sigv4::Credential,
    policy_target: Option<String>,
    allow_wss: bool,
    grants: Grants,
}

type Grants = BTreeMap<String, BTreeMap<String, BTreeMap<String, bool>>>;

impl Principal {
    fn allows(
        &self,
        service: &str,
        action: &str,
        resource: &str,
        include_socket_information: bool,
    ) -> bool {
        self.grants
            .get(service)
            .and_then(|actions| actions.get(action))
            .is_some_and(|grants| {
                [resource, "*"].into_iter().any(|key| {
                    grants
                        .get(key)
                        .is_some_and(|&allow_socket| !include_socket_information || allow_socket)
                })
            })
    }

    fn allows_pass_role(&self, role: &str) -> bool {
        self.grants
            .get("iam")
            .and_then(|actions| actions.get("PassRole"))
            .is_some_and(|roles| roles.contains_key(role))
    }
}

struct Namespace {
    region: String,
    account: String,
    address: Authority,
    credentials: BTreeMap<String, Principal>,
    ca: Option<Arc<certificates::CertificateAuthority>>,
    certificate_work: Arc<Semaphore>,
    fleet_provisioning: Option<Arc<mqx_iot::provisioning::Service>>,
    providers: Option<Providers>,
    credentials_provider_address: Option<Authority>,
    destinations: Arc<Destinations>,
    authorizer: Option<Arc<iot_authorizer::Client>>,
    certificate_provider: Option<Arc<iot_certificate_provider::Service>>,
    domain_bindings: Vec<domains::Binding>,
}

struct Config {
    bind: SocketAddr,
    tls: TlsConfig,
    namespace: Namespace,
    connectors: Option<serde_json::Value>,
    credentials_provider: Option<iot_credentials::Config>,
    https_domains: Vec<HttpsDomain>,
}

impl Config {
    fn load(path: &Path, listeners: &[ListenerConfig]) -> Result<Self, ServerError> {
        let bytes = Zeroizing::new(read_operator_file(path, "Unable to read AWS IoT config")?);
        let invalid = |line, message: &str| ServerError::Config {
            path: path.into(),
            line,
            message: message.into(),
        };
        // Serde's error text can contain tokens from the credential file.
        let mut file: FileConfig = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(e.line().max(1), "Invalid AWS IoT config JSON or field type"))?;
        drop(bytes);
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        let ca = file.ca.take();
        let provisioning = file.fleet_provisioning.take();
        let providers = file.providers.take();
        let credentials_provider = file.credentials_provider.take();
        let authorizer = file.authorizer_lambda.take();
        let certificate_provider = file.certificate_provider_lambda.take();
        let mut config = Self::from_file(path, file).map_err(|message| invalid(1, message))?;
        if let Some(ca) = ca {
            let cert = read_operator_file(
                &directory.join(ca.certfile),
                "Unable to read AWS IoT CA certificate",
            )?;
            let key = Zeroizing::new(read_operator_file(
                &directory.join(ca.keyfile),
                "Unable to read AWS IoT CA private key",
            )?);
            config.namespace.ca = Some(Arc::new(
                certificates::CertificateAuthority::from_pem(&cert, &key)
                    .map_err(|message| invalid(1, message))?,
            ));
        }
        if let Some(settings) = provisioning {
            config.namespace.fleet_provisioning = Some(
                crate::iot_provisioning::load(
                    config.namespace.ca.as_ref(),
                    &config.namespace.account,
                    settings,
                )
                .map_err(|message| invalid(1, message))?,
            );
        }
        config.namespace.providers = providers
            .map(|mut provider| {
                provider.resolve_paths(directory);
                Providers::from_config(provider)
            })
            .transpose()
            .map_err(|_| invalid(1, "Invalid AWS IoT providers configuration"))?;
        config.credentials_provider = credentials_provider
            .map(|provider| iot_credentials::Config::load(provider, directory))
            .transpose()
            .map_err(|message| invalid(1, message))?;
        if let Some(provider) = &config.credentials_provider {
            if config
                .namespace
                .credentials
                .contains_key(provider.signer_access_key())
            {
                return Err(invalid(
                    1,
                    "The AWS IoT credential provider signing key must not be an inbound credential",
                ));
            }
            config.namespace.credentials_provider_address = Some(provider.address().clone());
        }
        if let Some(file) = authorizer {
            let client = iot_authorizer::Client::load(file, directory)
                .map_err(|message| invalid(1, message))?;
            if config
                .namespace
                .credentials
                .contains_key(client.signer_access_key())
            {
                return Err(invalid(
                    1,
                    "The AWS IoT authorizer signing key must not be an inbound credential",
                ));
            }
            config.namespace.authorizer = Some(client);
        }
        if let Some(file) = certificate_provider {
            let client = iot_certificate_provider::Service::load(
                file,
                directory,
                &config.namespace.region,
                &config.namespace.account,
            )
            .map_err(|message| invalid(1, message))?;
            if config
                .namespace
                .credentials
                .contains_key(client.signer_access_key())
            {
                return Err(invalid(
                    1,
                    "The AWS IoT certificate provider signing key must not be an inbound credential",
                ));
            }
            config.namespace.certificate_provider = Some(Arc::new(client));
        }
        let namespace = &mut config.namespace;
        for listener in listeners {
            if let Some(binding) =
                iot_domains::listener_binding(listener, &namespace.region, &namespace.account)?
            {
                namespace.domain_bindings.push(binding);
            }
        }
        iot_domains::validate_catalog(
            &mut namespace.domain_bindings,
            std::iter::once(namespace.address.as_str()).chain(
                namespace
                    .credentials_provider_address
                    .as_ref()
                    .map(Authority::as_str),
            ),
        )
        .map_err(|message| invalid(1, message))?;
        Ok(config)
    }

    fn from_file(path: &Path, file: FileConfig) -> Result<Self, &'static str> {
        let region = file.region;
        if region.len() > 32
            || region.split('-').count() < 3
            || !region.split('-').all(|p| {
                !p.is_empty()
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
            || !region
                .rsplit('-')
                .next()
                .unwrap_or_default()
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            return Err("AWS IoT region must be a lowercase region code");
        }
        let account = file.account;
        if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
            return Err("AWS IoT account must be a 12-digit string");
        }
        let address = parse_authority(&file.endpoint_address).ok_or(
            "AWS IoT endpoint_address must be a DNS name or IP address with optional port",
        )?;
        if file.bind.port() == 0 {
            return Err("AWS IoT bind must specify a nonzero port");
        }
        if file.certfile.as_os_str().is_empty() || file.keyfile.as_os_str().is_empty() {
            return Err("AWS IoT certfile and keyfile are required");
        }
        if file.credentials.is_empty() {
            return Err("AWS IoT config requires at least one credential");
        }
        let arn_prefix = format!("arn:aws:iot:{region}:{account}:");
        let mut credentials = BTreeMap::new();
        for entry in file.credentials {
            if entry.access_key.is_empty()
                || entry.access_key.len() > 128
                || !entry.access_key.bytes().all(|b| b.is_ascii_alphanumeric())
                || !secret_value(&entry.secret_key)
                || entry
                    .session_token
                    .as_deref()
                    .is_some_and(|value| !secret_value(value))
            {
                return Err("Invalid AWS IoT credential fields");
            }
            let policy_resource = entry
                .policy_target
                .as_deref()
                .and_then(|target| target.strip_prefix(&arn_prefix));
            if entry.policy_target.is_some()
                && !policy_resource.is_some_and(|target| {
                    target.split_once('/').is_some_and(|(kind, name)| {
                        matches!(kind, "cert" | "thinggroup")
                            && !name.is_empty()
                            && !name
                                .chars()
                                .any(|c| c.is_control() || matches!(c, '*' | '?' | '/'))
                    })
                })
            {
                return Err(
                    "AWS IoT policy_target must be an exact local certificate or thing group ARN",
                );
            }
            if entry.allow_wss
                && !policy_resource
                    .and_then(|resource| resource.strip_prefix("cert/"))
                    .is_some_and(|id| {
                        id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    })
            {
                return Err("AWS IoT allow_wss requires an exact local certificate ARN");
            }
            let mut grants = Grants::new();
            for grant in entry.allow {
                let (service, action) = grant
                    .action
                    .split_once(':')
                    .filter(|(service, action)| {
                        (matches!(*service, "iot" | "iotwireless" | "iotdeviceadvisor")
                            || (*service, *action) == ("iam", "PassRole"))
                            && !action.is_empty()
                            && action.bytes().all(|b| b.is_ascii_alphanumeric())
                    })
                    .ok_or("AWS IoT grants require an exact service:Action")?;
                if grant.include_socket_information && (service, action) != ("iot", "GetConnection")
                {
                    return Err(
                        "include_socket_information is only valid for iot:GetConnection grants",
                    );
                }
                if service == "iam" {
                    if !mqx_iot::role_aliases::valid_local_role_arn(
                        &grant.resource,
                        &region,
                        &account,
                    ) {
                        return Err("iam:PassRole grants require an exact local IAM role ARN");
                    }
                } else if grant.resource != "*"
                    && (service != "iot"
                        || !grant
                            .resource
                            .strip_prefix(&arn_prefix)
                            .is_some_and(|suffix| {
                                !suffix.is_empty() && !suffix.chars().any(char::is_control)
                            }))
                {
                    return Err("AWS IoT grants require an exact local IoT resource ARN or '*'");
                }
                grants
                    .entry(service.into())
                    .or_default()
                    .entry(action.into())
                    .or_default()
                    .entry(grant.resource)
                    .and_modify(|allowed| *allowed |= grant.include_socket_information)
                    .or_insert(grant.include_socket_information);
            }
            if grants.is_empty() && !entry.allow_wss {
                return Err("AWS IoT credential requires at least one explicit grant");
            }
            let credential = sigv4::Credential {
                access_key: entry.access_key.clone(),
                secret_key: entry.secret_key,
                session_token: entry.session_token,
            };
            if credentials
                .insert(
                    entry.access_key,
                    Principal {
                        credential,
                        policy_target: entry.policy_target,
                        allow_wss: entry.allow_wss,
                        grants,
                    },
                )
                .is_some()
            {
                return Err("Duplicate AWS IoT access key ID");
            }
        }
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        let destinations = Arc::new(Destinations::from_config(
            file.destinations,
            directory,
            &address,
        )?);
        let https_domains = file
            .https_domains
            .into_iter()
            .map(|file| HttpsDomain::load(file, directory, &region, &account))
            .collect::<Result<Vec<_>, _>>()?;
        let domain_bindings = https_domains
            .iter()
            .map(|entry| entry.binding().clone())
            .collect();
        Ok(Self {
            bind: file.bind,
            tls: TlsConfig {
                certfile: Some(directory.join(file.certfile)),
                keyfile: Some(directory.join(file.keyfile)),
                ..TlsConfig::default()
            },
            namespace: Namespace {
                region,
                account,
                address,
                credentials,
                ca: None,
                certificate_work: Arc::new(Semaphore::new(MAX_CERTIFICATE_WORK)),
                fleet_provisioning: None,
                providers: None,
                credentials_provider_address: None,
                destinations,
                authorizer: None,
                certificate_provider: None,
                domain_bindings,
            },
            connectors: file.connectors,
            credentials_provider: None,
            https_domains,
        })
    }
}

pub(crate) fn read_operator_file(
    path: &Path,
    operation: &'static str,
) -> Result<Vec<u8>, ServerError> {
    let error = |source| ServerError::File {
        operation,
        path: path.into(),
        source,
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(error)?;
    if !file.metadata().map_err(error)?.is_file() {
        return Err(error(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let mut bytes = Vec::new();
    file.take(CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() as u64 > CONFIG_BYTES {
        return Err(error(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file exceeds 1 MiB",
        )));
    }
    Ok(bytes)
}

fn secret_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && value.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn parse_authority(value: &str) -> Option<Authority> {
    let authority: Authority = value.parse().ok()?;
    let host = authority.host();
    if value.contains('@') || host.is_empty() {
        return None;
    }
    let valid_host = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().is_ok()
    } else {
        let labels = host.strip_suffix('.').unwrap_or(host);
        labels.len() <= 253
            && labels.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    (valid_host && (value.len() == host.len() || authority.port_u16().is_some_and(|p| p != 0)))
        .then_some(authority)
}

/// Compare HTTPS routing authorities, not SigV4 inputs. The signature must
/// still verify against the original wire Host, without rewriting its bytes.
pub(crate) fn https_authority_matches(received: &str, expected: &str) -> bool {
    fn parts(authority: &str) -> Option<(&str, u16)> {
        if !authority.ends_with(']')
            && let Some((host, port)) = authority.rsplit_once(':')
        {
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            return Some((host, port.parse().ok()?));
        }
        Some((authority, 443))
    }
    matches!((parts(received), parts(expected)), (Some((a, p)), Some((b, q))) if p == q && a.eq_ignore_ascii_case(b))
}

/// SigV4 authenticator for an explicitly configured, dedicated AWS IoT WSS listener.
#[derive(Clone)]
pub struct IotWebsocketAuth(Arc<Namespace>);

impl IotWebsocketAuth {
    /// Authenticate the original bodyless `GET /mqtt` upgrade after TLS.
    /// The caller must still check that the returned certificate is active and
    /// enforce its registered IoT policy on the MQTT connection.
    pub fn authenticate(
        &self,
        target: &str,
        headers: &[(&str, &str)],
        expected_authority: &str,
    ) -> Option<String> {
        if target.contains('#') {
            return None;
        }
        let uri: Uri = target.parse().ok()?;
        if uri.scheme().is_some()
            || uri.authority().is_some()
            || uri.path() != "/mqtt"
            || uri.query().is_none()
        {
            return None;
        }
        let mut request_headers = HeaderMap::with_capacity(headers.len());
        for &(name, value) in headers {
            let name = header::HeaderName::from_bytes(name.as_bytes()).ok()?;
            let value = header::HeaderValue::from_str(value).ok()?;
            request_headers.append(name, value);
        }
        if request_headers.contains_key(header::AUTHORIZATION)
            || !request_headers.get(header::HOST).is_some_and(|host| {
                host.to_str().is_ok_and(|host| {
                    https_authority_matches(host.trim_ascii(), expected_authority)
                })
            })
        {
            return None;
        }
        let access_key = sigv4::access_key(&uri, &request_headers).ok()?;
        let principal = self
            .0
            .credentials
            .get(&access_key)
            .filter(|p| p.allow_wss)?;
        sigv4::verify(
            &Method::GET,
            &uri,
            &request_headers,
            b"",
            &principal.credential,
            Utc::now(),
            &self.0.region,
            "iotdevicegateway",
        )
        .ok()?;
        principal.policy_target.clone()
    }
}

/// Dedicated AWS IoT HTTP/1.1 endpoint. It does not share MQTT or HTTP API sockets.
pub struct IotEndpoint {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    namespace: Arc<Namespace>,
    connectors: Option<serde_json::Value>,
    credentials_provider: Option<iot_credentials::Listener>,
    https_domains: Vec<BoundHttpsDomain>,
}

impl IotEndpoint {
    pub fn check_config(path: &Path) -> Result<Option<serde_json::Value>, ServerError> {
        Self::check_config_with_listeners(path, &[])
    }

    pub fn check_config_with_listeners(
        path: &Path,
        listeners: &[ListenerConfig],
    ) -> Result<Option<serde_json::Value>, ServerError> {
        Config::load(path, listeners).map(|config| config.connectors)
    }

    pub async fn bind(path: &Path) -> Result<Self, ServerError> {
        Self::bind_with_listeners(path, &[]).await
    }

    pub async fn bind_with_listeners(
        path: &Path,
        listeners: &[ListenerConfig],
    ) -> Result<Self, ServerError> {
        let config = Config::load(path, listeners)?;
        let Some(ListenerAcceptor::Rustls(acceptor)) =
            acceptor_for(config.bind.port(), ListenerProtocol::HttpApi, &config.tls)?
        else {
            return Err(ServerError::Tls {
                port: config.bind.port(),
                message: "AWS IoT requires a certificate and private key".into(),
            });
        };
        let listener =
            TcpListener::bind(config.bind)
                .await
                .map_err(|source| ServerError::Bind {
                    endpoint: config.bind.to_string(),
                    source,
                })?;
        let credentials_provider = match config.credentials_provider {
            Some(provider) => Some(provider.bind().await?),
            None => None,
        };
        let mut https_domains = Vec::with_capacity(config.https_domains.len());
        for domain in config.https_domains {
            https_domains.push(domain.bind().await?);
        }
        Ok(Self {
            listener,
            acceptor,
            namespace: Arc::new(config.namespace),
            connectors: config.connectors,
            credentials_provider,
            https_domains,
        })
    }

    pub fn namespace(&self) -> (String, String) {
        (
            self.namespace.region.clone(),
            self.namespace.account.clone(),
        )
    }

    pub fn websocket_authenticator(&self) -> IotWebsocketAuth {
        IotWebsocketAuth(self.namespace.clone())
    }

    pub(crate) fn authorizer_client(&self) -> Option<&Arc<iot_authorizer::Client>> {
        self.namespace.authorizer.as_ref()
    }

    pub(crate) fn fleet_service(&self) -> Option<&Arc<mqx_iot::provisioning::Service>> {
        self.namespace.fleet_provisioning.as_ref()
    }

    pub(crate) fn certificate_provider(&self) -> Option<Arc<iot_certificate_provider::Service>> {
        self.namespace.certificate_provider.clone()
    }

    pub(crate) fn domain_catalog(&self) -> &[domains::Binding] {
        &self.namespace.domain_bindings
    }

    pub(crate) fn has_domain_binding(&self, binding: &domains::Binding) -> bool {
        let catalog = self.domain_catalog();
        catalog
            .binary_search_by(|entry| entry.domain_name.cmp(&binding.domain_name))
            .is_ok_and(|index| &catalog[index] == binding)
    }

    pub fn destinations(&self) -> Arc<Destinations> {
        self.namespace.destinations.clone()
    }

    pub fn take_connectors(&mut self) -> Option<serde_json::Value> {
        self.connectors.take()
    }

    pub async fn run(mut self, broker: Broker, ready: Ready) -> Result<(), ServerError> {
        if let Some(provider) = self.credentials_provider.take() {
            tokio::try_join!(
                self.run_http(broker.clone(), ready.clone()),
                provider.run(broker, ready)
            )?;
            Ok(())
        } else {
            self.run_http(broker, ready).await
        }
    }

    async fn run_http(self, broker: Broker, ready: Ready) -> Result<(), ServerError> {
        if self.https_domains.is_empty() {
            return run_http_listener(
                self.listener,
                self.acceptor,
                self.namespace,
                broker,
                ready,
                None,
            )
            .await;
        }
        let mut listeners = JoinSet::new();
        listeners.spawn(run_http_listener(
            self.listener,
            self.acceptor,
            self.namespace.clone(),
            broker.clone(),
            ready.clone(),
            None,
        ));
        for bound in self.https_domains {
            let domain = Arc::new(DomainAlias {
                authority: bound.authority,
                binding: bound.binding,
            });
            listeners.spawn(run_http_listener(
                bound.listener,
                bound.acceptor,
                self.namespace.clone(),
                broker.clone(),
                ready.clone(),
                Some(domain),
            ));
        }
        match listeners.join_next().await {
            Some(Ok(Err(error))) => Err(error),
            _ => Err(ServerError::ListenerTask(
                "AWS IoT HTTPS listener stopped".into(),
            )),
        }
    }
}

struct DomainAlias {
    authority: String,
    binding: domains::Binding,
}

async fn run_http_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    namespace: Arc<Namespace>,
    broker: Broker,
    ready: Ready,
    domain: Option<Arc<DomainAlias>>,
) -> Result<(), ServerError> {
    let bind = listener
        .local_addr()
        .map_err(|_| ServerError::ListenerTask("AWS IoT listener address unavailable".into()))?;
    tracing::info!(%bind, "AWS IoT HTTPS listener opened");
    // Dropping this future with the rest of the server aborts in-flight connections.
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if clients.len() < MAX_CONNECTIONS => {
                let stream = match result {
                    Ok((stream, _)) => stream,
                    Err(error) if matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted) => continue,
                    Err(error) => return Err(ServerError::ListenerTask(format!("AWS IoT listener: {error}"))),
                };
                clients.spawn(serve_connection(stream, acceptor.clone(), namespace.clone(), broker.clone(), ready.clone(), domain.clone()));
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    namespace: Arc<Namespace>,
    broker: Broker,
    ready: Ready,
    domain: Option<Arc<DomainAlias>>,
) {
    let tls = async {
        match domain.as_ref() {
            Some(domain) => iot_domains::accept(&acceptor, &domain.binding, &broker, stream).await,
            None if namespace.domain_bindings.is_empty() => acceptor.accept(stream).await,
            None => {
                iot_domains::accept_unbound(&acceptor, &namespace.domain_bindings, stream).await
            }
        }
    };
    let Ok(Ok(stream)) = timeout(TLS_TIMEOUT, tls).await else {
        return;
    };
    let namespace = namespace.as_ref();
    let broker = &broker;
    let ready = ready.as_ref();
    let domain = domain.as_deref();
    let custom_http = namespace
        .authorizer
        .as_ref()
        .filter(|_| domain.is_none())
        .filter(|client| client.allows_http())
        .and_then(|_| HttpConnection::new(stream.get_ref().1.server_name()));
    let custom_http = custom_http.as_ref();
    let connection = http1::Builder::new()
        // Authorizer caching is scoped to this TLS connection, never to a Host or peer IP.
        .keep_alive(custom_http.is_some())
        .max_buf_size(16 * 1024)
        .max_headers(64)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |request| async move {
                Ok::<_, Infallible>(
                    namespace
                        .request(request, broker, ready, custom_http, domain)
                        .await
                        .unwrap_or_else(http_response),
                )
            }),
        );
    // Includes response writes, even if a client stops reading.
    let _ = timeout(HTTP_TIMEOUT, connection).await;
}

impl Namespace {
    async fn request(
        &self,
        request: Request<Incoming>,
        broker: &Broker,
        ready: &(dyn Fn() -> bool + Send + Sync),
        custom_http: Option<&HttpConnection>,
        domain: Option<&DomainAlias>,
    ) -> Result<Response<Full<Bytes>>, IotResponse> {
        let (mut parts, body) = request.into_parts();
        for (name, value) in &mut parts.headers {
            if matches!(name.as_str(), "authorization" | "x-amz-security-token") {
                value.set_sensitive(true);
            }
        }
        let headers = &parts.headers;
        let uri = &parts.uri;
        let hosts = headers.get_all(header::HOST);
        let mut hosts = hosts.iter();
        let authority = domain.map_or(self.address.as_str(), |domain| domain.authority.as_str());
        if !hosts.next().is_some_and(|host| {
            host.to_str()
                .is_ok_and(|host| https_authority_matches(host, authority))
        }) || hosts.next().is_some()
            || uri.scheme().is_some()
            || uri.authority().is_some()
        {
            return Err(denied());
        }
        if !headers.contains_key(header::AUTHORIZATION) {
            let (Some(client), Some(connection)) = (&self.authorizer, custom_http) else {
                return Err(denied());
            };
            if parts.method != Method::POST || !client.allows_http() {
                return Err(denied());
            }
            let input = iot_authorizer::http_input(uri, headers)?;
            let path = decode_path(uri).ok_or_else(|| invalid("Invalid publish path"))?;
            if mqx_iot::route_for_service("POST", &path, "iotdata") != Some("Publish") {
                return Err(denied());
            }
            if !ready() {
                return Err(unavailable());
            }
            if headers.contains_key(header::CONTENT_ENCODING) {
                return Err(invalid("Content encoding is not supported"));
            }
            // Only the authorizer parser handles credential-bearing query values.
            let request = self.broker_request(
                "Publish",
                path,
                BTreeMap::new(),
                read_body_with_deadline(body).await?,
                Utc::now(),
            )?;
            return Ok(http_response(
                client
                    .publish_http(broker, request, input, connection)
                    .await,
            ));
        }
        let (access_key, signed_service) =
            sigv4::signing_scope(uri, headers).map_err(|_| denied())?;
        let principal = self.credentials.get(&access_key).ok_or_else(denied)?;
        // Providers have independent routes, including their own /endpoint.
        // The claimed service is untrusted until verify checks this exact scope.
        let native = if matches!(signed_service.as_str(), "iotwireless" | "iotdeviceadvisor") {
            None
        } else {
            let (path, query) = decode_target(uri)
                .ok_or_else(|| invalid("Expected an unambiguous origin-form request URI"))?;
            if query.keys().any(|key| {
                key.get(..6)
                    .is_some_and(|p| p.eq_ignore_ascii_case("x-amz-"))
                    || key.eq_ignore_ascii_case("x-amzn-principal")
            }) {
                return Err(denied());
            }
            let action = mqx_iot::route_for_service(parts.method.as_str(), &path, &signed_service)
                .ok_or_else(|| {
                    IotResponse::error(404, "ResourceNotFoundException", "Unsupported action")
                })?;
            Some((action, path, query))
        };
        let service = native
            .as_ref()
            .map_or(signed_service.as_str(), |(a, _, _)| {
                mqx_iot::signing_service(a)
            });
        if domain.is_some() && service != "iotdata" {
            return Err(denied());
        }
        let body = read_body_with_deadline(body).await?;
        let now = Utc::now();
        sigv4::verify(
            &parts.method,
            uri,
            headers,
            &body,
            &principal.credential,
            now,
            &self.region,
            service,
        )
        .map_err(|_| denied())?;
        if headers.contains_key(header::CONTENT_ENCODING) {
            return Err(invalid("Content encoding is not supported"));
        }

        let Some((action, mut path, mut query)) = native else {
            let providers = self.providers.as_ref().ok_or_else(denied)?;
            let route = providers
                .route(service, &parts.method, uri)
                .map_err(provider_error)?;
            let full_action = route.action();
            let operation = full_action
                .split_once(':')
                .filter(|(prefix, _)| *prefix == service)
                .map(|(_, operation)| operation)
                .ok_or_else(denied)?;
            if !principal.allows(service, operation, "*", false) {
                return Err(denied());
            }
            route.authorize(&self.account).map_err(provider_error)?;
            if !ready() {
                return Err(unavailable());
            }
            if principal
                .policy_target
                .as_ref()
                .is_some_and(|target| !broker.iot_allows(target, full_action, "*"))
            {
                return Err(denied());
            }
            return route
                .forward(&self.account, headers, Bytes::from(body))
                .await
                .map_err(provider_error);
        };
        if domain.is_some_and(|domain| !broker.iot_domain_enabled(&domain.binding)) {
            return Err(denied());
        }
        let operation = mqx_iot::iam_operation(action);
        if mqx_iot::destinations::handles(action) {
            if !principal
                .grants
                .get("iot")
                .is_some_and(|actions| actions.contains_key(operation))
            {
                return Err(denied());
            }
            self.destinations.authorization_path(
                action,
                &mut path,
                &body,
                &self.region,
                &self.account,
                broker,
            )?;
        }
        copy_iot_headers(action, headers, &mut query)?;
        let request = self.broker_request(action, path, query, body, now)?;
        let resources = mqx_iot::request_resources(&request)?;
        let include_socket_information =
            action == "GetConnection" && mqx_iot::get_connection_socket_information(&request)?;
        if !resources.all_allowed(|resource| {
            principal.allows("iot", operation, resource, include_socket_information)
        }) {
            if action == "GetConnection" {
                return Err(IotResponse::error(
                    403,
                    "ForbiddenException",
                    "Request not authorized",
                ));
            }
            return Err(denied());
        }
        if !ready() {
            return Err(unavailable());
        }
        // GetConnection evaluates its signed query condition in the committed state.
        if action != "GetConnection"
            && principal.policy_target.as_ref().is_some_and(|target| {
                let action = format!("iot:{operation}");
                !resources.all_allowed(|resource| broker.iot_allows(target, &action, resource))
            })
        {
            return Err(denied());
        }
        if action == "DescribeEndpoint" {
            return describe_endpoint(
                &self.address,
                self.credentials_provider_address.as_ref(),
                &request.query,
                &request.body,
            )
            .map(http_response);
        }
        if let Some(tag_arn) = mqx_iot::tagging_resource(&request)?
            && (!principal.allows("iot", "TagResource", &tag_arn, false)
                || principal
                    .policy_target
                    .as_ref()
                    .is_some_and(|target| !broker.iot_allows(target, "iot:TagResource", &tag_arn)))
        {
            return Err(denied());
        }
        if mqx_iot::logging::handles(action) {
            let control = mqx_iot::logging::Control::parse(&request)?;
            if control
                .pass_role()
                .is_some_and(|role| !principal.allows_pass_role(role))
            {
                return Err(denied());
            }
            let response = timeout(
                BROKER_TIMEOUT,
                broker.iot_logging_request(control, principal.policy_target.clone()),
            )
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
            return Ok(http_response(response));
        }
        let role = match action {
            "CreateRoleAlias" | "UpdateRoleAlias" => mqx_iot::role_aliases::passing_role(&request)?,
            "CreateProvisioningTemplate" | "UpdateProvisioningTemplate" => {
                mqx_iot::provisioning::passing_role(&request)?
            }
            _ => None,
        };
        if role.is_some_and(|role| !principal.allows_pass_role(&role)) {
            return Err(denied());
        }
        if matches!(action, "RegisterCACertificate" | "UpdateCACertificate")
            && let Some(role) = broker.iot_jitp_passing_role(&request)?
        {
            if !principal.allows_pass_role(&role) {
                return Err(denied());
            }
            return crate::iot_provisioning::commit(
                self.fleet_provisioning.as_ref(),
                broker,
                request,
                principal.policy_target.clone(),
                Some(role),
                BROKER_TIMEOUT,
            )
            .await
            .map(http_response);
        }
        domains::validate_request(&request, &self.domain_bindings, |name| {
            broker.iot_domain_binding(name)
        })?;
        if action == "TestInvokeAuthorizer" {
            let client = self.authorizer.as_ref().ok_or_else(unavailable)?;
            return Ok(http_response(
                client
                    .test_invoke(broker, &request, principal.policy_target.as_deref())
                    .await,
            ));
        }
        if mqx_iot::destinations::handles(action) {
            return Ok(http_response(
                self.destinations
                    .handle(request, principal.policy_target.clone(), broker)
                    .await,
            ));
        }
        self.commit(broker, request, principal.policy_target.clone())
            .await
            .map(http_response)
    }

    fn broker_request(
        &self,
        action: &str,
        path: Vec<String>,
        query: BTreeMap<String, String>,
        body: Vec<u8>,
        now: DateTime<Utc>,
    ) -> Result<mqx_iot::Request, IotResponse> {
        let now = u64::try_from(now.timestamp()).map_err(|_| internal("Invalid server clock"))?;
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| internal("Server randomness unavailable"))?;
        Ok(mqx_iot::Request {
            action: action.into(),
            path,
            query,
            body,
            region: self.region.clone(),
            account: self.account.clone(),
            now,
            nonce,
            mqtt: false,
        })
    }

    async fn commit(
        &self,
        broker: &Broker,
        mut request: mqx_iot::Request,
        policy_target: Option<String>,
    ) -> Result<IotResponse, IotResponse> {
        if mqx_iot::provisioning::handles(&request) {
            return crate::iot_provisioning::commit(
                self.fleet_provisioning.as_ref(),
                broker,
                request,
                policy_target,
                None,
                BROKER_TIMEOUT,
            )
            .await;
        }
        let (request, key_pair) = if matches!(
            request.action.as_str(),
            "CreateKeysAndCertificate"
                | "CreateCertificateFromCsr"
                | "RegisterCertificateWithoutCA"
                | "RegisterCertificate"
                | "RegisterCACertificate"
                | "GetRegistrationCode"
        ) {
            let permit = self
                .certificate_work
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    IotResponse::error(429, "ThrottlingException", "Certificate processing is busy")
                })?;
            let ca = self.ca.clone();
            spawn_blocking(move || {
                // A timed-out HTTP connection cannot cancel a running blocking job.
                let _permit = permit;
                let key_pair = certificates::prepare(&mut request, ca.as_deref())?;
                Ok::<_, IotResponse>((request, key_pair))
            })
            .await
            .map_err(|_| internal("Certificate processing failed"))??
        } else {
            let key_pair = certificates::prepare(&mut request, self.ca.as_deref())?;
            (request, key_pair)
        };
        let broker_timeout = if request.action == "SendDirectMessage" {
            DIRECT_MESSAGE_TIMEOUT
        } else {
            BROKER_TIMEOUT
        };
        let response = timeout(
            broker_timeout,
            broker.iot_authorized_request(request, policy_target),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        Ok(match key_pair {
            Some(key_pair) if (200..300).contains(&response.status) => key_pair.complete(response),
            _ => response,
        })
    }
}

fn describe_endpoint(
    address: &Authority,
    credentials_provider: Option<&Authority>,
    query: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<IotResponse, IotResponse> {
    if !body.is_empty() || query.keys().any(|key| key != "endpointType") {
        return Err(invalid(
            "DescribeEndpoint accepts only endpointType and no body",
        ));
    }
    let address = match query.get("endpointType").map(String::as_str) {
        None | Some("iot:Data-ATS" | "iot:Data" | "iot:Jobs") => address,
        Some("iot:CredentialProvider") => credentials_provider
            .ok_or_else(|| invalid("The credential provider endpoint is not configured"))?,
        Some(_) => return Err(invalid("Unsupported endpointType")),
    };
    Ok(IotResponse::json(
        200,
        json!({"endpointAddress": address.as_str()}),
    ))
}

fn copy_iot_headers(
    action: &str,
    headers: &HeaderMap,
    query: &mut BTreeMap<String, String>,
) -> Result<(), IotResponse> {
    // SigV4 verification requires signatures on all of these headers. The
    // original query is checked separately to prevent spoofing a header value.
    for name in headers.keys().map(|name| name.as_str()) {
        let supported = match name {
            "x-amz-mqtt5-user-properties"
            | "x-amz-mqtt5-payload-format-indicator"
            | "x-amz-mqtt5-correlation-data" => matches!(action, "Publish" | "SendDirectMessage"),
            "x-amz-tagging" => action == "CreateTopicRule",
            "x-amzn-principal" => matches!(
                action,
                "AttachThingPrincipal"
                    | "DetachThingPrincipal"
                    | "ListPrincipalThings"
                    | "ListPrincipalThingsV2"
            ),
            _ if name.starts_with("x-amz-mqtt5-") => false,
            _ => continue,
        };
        if !supported {
            return Err(invalid("Header not supported for this action"));
        }
        let values = headers.get_all(name);
        let mut values = values.iter();
        let value = values
            .next()
            .and_then(|value| value.to_str().ok())
            .filter(|value| {
                value.trim() == *value
                    && !value.bytes().any(|b| b.is_ascii_control())
                    && !value.contains("  ")
            })
            .ok_or_else(|| invalid("Invalid AWS IoT header value"))?;
        if values.next().is_some() {
            return Err(invalid("Duplicate AWS IoT header"));
        }
        query.insert(name.into(), value.into());
    }
    Ok(())
}

fn provider_error(error: ProviderError) -> IotResponse {
    IotResponse::error(error.status.as_u16(), error.code, error.message)
}

fn internal(message: &str) -> IotResponse {
    IotResponse::error(500, "InternalFailureException", message)
}

async fn read_body_with_deadline(body: Incoming) -> Result<Vec<u8>, IotResponse> {
    timeout(BODY_TIMEOUT, read_body(body))
        .await
        .map_err(|_| IotResponse::error(408, "RequestTimeout", "Request body timed out"))?
}

async fn read_body(mut body: Incoming) -> Result<Vec<u8>, IotResponse> {
    let too_large = || {
        IotResponse::error(
            413,
            "RequestEntityTooLargeException",
            "Request body exceeds 128 KiB",
        )
    };
    if body.size_hint().lower() > MAX_BODY as u64 {
        return Err(too_large());
    }
    let mut payload = Vec::with_capacity(body.size_hint().exact().unwrap_or_default() as usize);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| invalid("Invalid request body"))?;
        let data = frame
            .into_data()
            .map_err(|_| invalid("Request trailers are not supported"))?;
        if data.len() > MAX_BODY - payload.len() {
            return Err(too_large());
        }
        payload.extend_from_slice(&data);
    }
    Ok(payload)
}

fn decode_target(uri: &Uri) -> Option<(Vec<String>, BTreeMap<String, String>)> {
    let path = decode_path(uri)?;
    let mut query = BTreeMap::new();
    if let Some(raw) = uri.query().filter(|raw| !raw.is_empty()) {
        if raw.contains(['+', ';']) {
            return None;
        }
        for pair in raw.split('&') {
            let (key, value) = pair.split_once('=')?;
            let key = decode(key)?;
            if key.is_empty() || query.insert(key, decode(value)?).is_some() {
                return None;
            }
        }
    }
    Some((path, query))
}

fn decode_path(uri: &Uri) -> Option<Vec<String>> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return None;
    }
    // The SDK models these lists with a trailing slash. Keep it in the signed URI.
    match uri.path() {
        "/authorizers/" => return Some(vec!["authorizers".into()]),
        "/certificate-providers/" => return Some(vec!["certificate-providers".into()]),
        _ => (),
    }
    // Split before decoding: an SDK encodes a topic or ARN's slash inside a URI label.
    let mut segments = uri.path().strip_prefix('/')?.split('/');
    let first = decode(segments.next()?)?;
    if first.is_empty() || first.contains('/') || matches!(first.as_str(), "." | "..") {
        return None;
    }
    let allows_slash = matches!(
        first.as_str(),
        "topics" | "retainedMessage" | "attached-policies" | "connections"
    );
    let mut path = vec![first];
    for segment in segments {
        let segment = decode(segment)?;
        if segment.is_empty() || matches!(segment.as_str(), "." | "..") {
            return None;
        }
        path.push(segment);
    }
    if path.len() > 1 && matches!(path[0].as_str(), "destinations" | "confirmdestination") {
        // AWS uses a greedy URI label for destination ARNs and confirmation tokens.
        let label = path[1..].join("/");
        path.truncate(1);
        path.push(label);
        return Some(path);
    }
    if path.iter().skip(2).any(|s| s.contains('/'))
        || path.get(1).is_some_and(|s| s.contains('/'))
            && !(allows_slash && (path.len() == 2 || path[0] == "connections" && path.len() == 3))
    {
        return None;
    }
    Some(path)
}

fn decode(raw: &str) -> Option<String> {
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' && !(bytes.next()?.is_ascii_hexdigit() && bytes.next()?.is_ascii_hexdigit())
        {
            return None;
        }
    }
    let decoded = percent_decode_str(raw).decode_utf8().ok()?;
    (!decoded.chars().any(|c| c.is_control() || c == '\\')).then(|| decoded.into_owned())
}

fn http_response(response: IotResponse) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(response.status);
    for (name, value) in response.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Full::new(Bytes::from(response.body)))
        .unwrap_or_else(|_| {
            Response::builder()
                .status(500)
                .body(Full::new(Bytes::new()))
                .expect("valid internal server error response")
        })
}

fn invalid(message: &str) -> IotResponse {
    IotResponse::error(400, "InvalidRequestException", message)
}

fn denied() -> IotResponse {
    IotResponse::error(403, "UnauthorizedException", "Request not authorized")
}

fn unavailable() -> IotResponse {
    IotResponse::error(
        503,
        "ServiceUnavailableException",
        "Broker is not ready or the request outcome is unknown",
    )
}
