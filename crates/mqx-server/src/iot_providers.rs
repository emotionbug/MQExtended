//! Explicit REST-JSON adapters for operator-selected IoT service origins.

mod model;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    time::Duration,
};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::Body as _,
    client::conn::http1,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
};
use hyper_util::rt::TokioIo;
use mqx_iot::sigv4::{self, Credential};
use openssl::{
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::store::X509StoreBuilder,
};
use serde::Deserialize;
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_openssl::SslStream;

use self::model::{Operation, Service};

const MAX_TARGET_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BYTES: usize = 128 * 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_IN_FLIGHT: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProvidersConfig {
    wireless: Option<ProviderConfig>,
    device_advisor: Option<ProviderConfig>,
}

impl ProvidersConfig {
    pub(crate) fn resolve_paths(&mut self, base: &Path) {
        for provider in [&mut self.wireless, &mut self.device_advisor]
            .into_iter()
            .flatten()
        {
            if let Some(path) = &mut provider.ca_file
                && path.is_relative()
            {
                *path = base.join(&*path);
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderConfig {
    origin: String,
    region: String,
    #[serde(deserialize_with = "credentials")]
    credentials: Credential,
    operations: Vec<String>,
    account_grants: BTreeMap<String, Vec<String>>,
    ca_file: Option<PathBuf>,
}

fn credentials<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Credential, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
    }

    let Fields {
        access_key_id,
        secret_access_key,
        session_token,
    } = Fields::deserialize(deserializer)?;
    Ok(Credential {
        access_key: access_key_id,
        secret_key: secret_access_key,
        session_token,
    })
}

#[derive(Default)]
pub(crate) struct Providers {
    wireless: Option<Provider>,
    device_advisor: Option<Provider>,
}

impl Providers {
    pub(crate) fn from_config(config: ProvidersConfig) -> Result<Self, String> {
        fn configure(
            service: Service,
            config: Option<ProviderConfig>,
        ) -> Result<Option<Provider>, String> {
            config
                .map(|config| Provider::new(service, config))
                .transpose()
                .map_err(|error| format!("{} provider: {error}", service.name()))
        }
        Ok(Self {
            wireless: configure(Service::Wireless, config.wireless)?,
            device_advisor: configure(Service::DeviceAdvisor, config.device_advisor)?,
        })
    }

    /// The listener must verify SigV4 with this exact signing service and
    /// enforce its own principal permissions before invoking `forward`.
    pub(crate) fn route<'a>(
        &'a self,
        service: &str,
        method: &'a Method,
        uri: &'a Uri,
    ) -> Result<ProviderRoute<'a>, ProviderError> {
        let provider = match service {
            "iotwireless" => self.wireless.as_ref(),
            "iotdeviceadvisor" => self.device_advisor.as_ref(),
            _ => return Err(UNKNOWN_OPERATION),
        }
        .ok_or(PROVIDER_DISABLED)?;
        if uri.scheme().is_some()
            || uri.authority().is_some()
            || !uri.path().starts_with('/')
            || uri
                .path_and_query()
                .is_none_or(|target| target.as_str().len() > MAX_TARGET_BYTES)
        {
            return Err(INVALID_TARGET);
        }
        let mut candidates = provider
            .service
            .operations()
            .iter()
            .filter(|operation| operation.method == method.as_str() && operation.matches_path(uri))
            .peekable();
        if candidates.peek().is_none() {
            return Err(UNKNOWN_OPERATION);
        }
        let operation = candidates
            .find(|operation| operation.matches_query(uri))
            .ok_or(INVALID_TARGET)?;
        Ok(ProviderRoute {
            provider,
            operation,
            method,
            uri,
        })
    }
}

pub(crate) struct ProviderRoute<'a> {
    provider: &'a Provider,
    operation: &'static Operation,
    method: &'a Method,
    uri: &'a Uri,
}

impl ProviderRoute<'_> {
    pub(crate) fn action(&self) -> &'static str {
        self.operation.action
    }

    pub(crate) fn authorize(&self, account_id: &str) -> Result<(), ProviderError> {
        let action = self.action();
        if !self.provider.operations.contains(action)
            || !self
                .provider
                .account_grants
                .get(account_id)
                .is_some_and(|grants| grants.contains(action))
        {
            return Err(ACCESS_DENIED);
        }
        Ok(())
    }

    /// Forward only after the listener has verified the inbound SigV4 and
    /// authorized the principal for the operation returned by `action`.
    pub(crate) async fn forward(
        &self,
        account_id: &str,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Response<Full<Bytes>>, ProviderError> {
        self.forward_at(account_id, headers, body, Utc::now()).await
    }

    async fn forward_at(
        &self,
        account_id: &str,
        headers: &HeaderMap,
        body: Bytes,
        now: DateTime<Utc>,
    ) -> Result<Response<Full<Bytes>>, ProviderError> {
        self.authorize(account_id)?;
        if body.len() > MAX_REQUEST_BYTES {
            return Err(REQUEST_TOO_LARGE);
        }
        if headers.contains_key(header::CONTENT_ENCODING)
            || (!body.is_empty() && matches!(*self.method, Method::GET | Method::DELETE))
        {
            return Err(INVALID_REQUEST);
        }
        let _permit = self
            .provider
            .in_flight
            .try_acquire()
            .map_err(|_| PROVIDER_BUSY)?;
        let outbound = self.signed_request(headers, body, now)?;
        timeout(TIMEOUT, self.provider.exchange(outbound))
            .await
            .map_err(|_| PROVIDER_TIMEOUT)?
    }

    fn signed_request(
        &self,
        incoming: &HeaderMap,
        body: Bytes,
        now: DateTime<Utc>,
    ) -> Result<Request<Full<Bytes>>, ProviderError> {
        let signed = original_signed_headers(incoming).ok_or(ACCESS_DENIED)?;
        let mut request = Request::new(());
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.uri.clone();
        let headers = request.headers_mut();
        headers.insert(header::HOST, self.provider.host_header.clone());
        for name in [header::CONTENT_TYPE, header::ACCEPT] {
            let mut values = incoming.get_all(&name).iter();
            if let Some(value) = values.next() {
                if !signed
                    .split(';')
                    .any(|signed_name| signed_name == name.as_str())
                    || values.next().is_some()
                    || value.len() > 512
                    || value.to_str().is_err()
                {
                    return Err(INVALID_REQUEST);
                }
                headers.insert(name, value.clone());
            }
        }
        sigv4::sign(
            self.method,
            self.uri,
            headers,
            &body,
            &self.provider.credential,
            now,
            &self.provider.region,
            self.provider.service.name(),
        )
        .map_err(|_| CANNOT_SIGN)?;
        Ok(request.map(|()| Full::new(body)))
    }
}

// The listener already parsed and verified this header using the shared signer.
// Read only the signed-header list: never forward the original header itself.
fn original_signed_headers(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    value
        .strip_prefix("AWS4-HMAC-SHA256 ")?
        .split(',')
        .find_map(|field| field.trim_ascii().strip_prefix("SignedHeaders="))
}

struct Provider {
    service: Service,
    host: String,
    host_header: HeaderValue,
    port: u16,
    region: String,
    credential: Credential,
    operations: BTreeSet<&'static str>,
    account_grants: BTreeMap<String, BTreeSet<&'static str>>,
    tls: SslConnector,
    in_flight: Semaphore,
}

impl Provider {
    fn new(service: Service, config: ProviderConfig) -> Result<Self, &'static str> {
        let (host, port, host_header) = parse_origin(&config.origin).ok_or(
            "expected a fixed HTTPS origin with no path, query, fragment or user information",
        )?;
        if !valid_region(&config.region)
            || !valid_access_key(&config.credentials.access_key)
            || !valid_secret(&config.credentials.secret_key)
            || config
                .credentials
                .session_token
                .as_deref()
                .is_some_and(|token| !valid_secret(token))
        {
            return Err("invalid outbound region or credential fields");
        }
        let mut operations = BTreeSet::new();
        for operation in config.operations {
            let modeled = service
                .operations()
                .iter()
                .find(|entry| entry.action == operation)
                .ok_or("operations require exact modeled IAM action names for this service")?;
            if !operations.insert(modeled.action) {
                return Err("duplicate provider operation");
            }
        }
        let mut account_grants = BTreeMap::new();
        for (account, grants) in config.account_grants {
            if account.len() != 12 || !account.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("account_grants keys must be 12-digit local account IDs");
            }
            let mut allowed = BTreeSet::new();
            for grant in grants {
                let action = operations
                    .get(grant.as_str())
                    .ok_or("account grant is not in the provider operation allowlist")?;
                if !allowed.insert(*action) {
                    return Err("duplicate provider account grant");
                }
            }
            account_grants.insert(account, allowed);
        }
        let mut tls = SslConnector::builder(SslMethod::tls_client())
            .map_err(|_| "cannot initialize TLS trust")?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(|_| "cannot set TLS version floor")?;
        if let Some(path) = config.ca_file {
            if path
                .to_str()
                .is_none_or(|value| value.is_empty() || value.contains('\0'))
            {
                return Err("TLS CA path must be UTF-8 without NUL");
            }
            // A configured private CA replaces system roots for this binding.
            let store = X509StoreBuilder::new()
                .map_err(|_| "cannot initialize private TLS trust")?
                .build();
            tls.set_cert_store(store);
            tls.set_ca_file(path)
                .map_err(|_| "cannot load configured TLS CA file")?;
        }
        Ok(Self {
            service,
            host,
            host_header,
            port,
            region: config.region,
            credential: config.credentials,
            operations,
            account_grants,
            tls: tls.build(),
            in_flight: Semaphore::new(MAX_IN_FLIGHT),
        })
    }

    async fn exchange(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Response<Full<Bytes>>, ProviderError> {
        let stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|_| UPSTREAM_FAILURE)?;
        let ssl = self
            .tls
            .configure()
            .and_then(|tls| tls.into_ssl(&self.host))
            .map_err(|_| UPSTREAM_FAILURE)?;
        let mut tls = SslStream::new(ssl, stream).map_err(|_| UPSTREAM_FAILURE)?;
        Pin::new(&mut tls)
            .connect()
            .await
            .map_err(|_| UPSTREAM_FAILURE)?;
        let (mut sender, connection) = http1::Builder::new()
            .max_headers(64)
            .max_buf_size(64 * 1024)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|_| UPSTREAM_FAILURE)?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| UPSTREAM_FAILURE)?;
            let (parts, body) = response.into_parts();
            // Never proxy a switch of protocol or a redirect, including Location.
            if parts.status.is_informational()
                || parts.status.is_redirection()
                || parts.headers.contains_key(header::CONTENT_ENCODING)
                || body.size_hint().lower() > MAX_RESPONSE_BYTES as u64
            {
                return Err(UPSTREAM_FAILURE);
            }
            let body = Limited::new(body, MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|_| UPSTREAM_FAILURE)?
                .to_bytes();
            let mut response = Response::new(Full::new(body));
            *response.status_mut() = parts.status;
            for name in [
                "content-type",
                "retry-after",
                "x-amzn-errortype",
                "x-amzn-requestid",
                "x-amz-request-id",
            ] {
                for value in parts.headers.get_all(name).iter() {
                    response.headers_mut().append(name, value.clone());
                }
            }
            Ok(response)
        };
        tokio::pin!(exchange);
        // Driving the transport in this future lets timeout/cancellation drop
        // the socket as well, without a detached connection task or a retry.
        tokio::select! {
            biased;
            response = &mut exchange => response,
            _ = connection => exchange.await,
        }
    }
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

fn valid_access_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_secret(value: &str) -> bool {
    !value.is_empty() && value.len() <= 16 * 1024 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn parse_origin(raw: &str) -> Option<(String, u16, HeaderValue)> {
    if raw.len() > 512 || raw.contains(['?', '#', '@', '%', '\\']) {
        return None;
    }
    let uri = raw.parse::<Uri>().ok()?;
    if uri.scheme_str() != Some("https") || uri.path() != "/" {
        return None;
    }
    let authority = uri.authority()?;
    let raw_host = authority.host();
    let host = raw_host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host.parse::<IpAddr>().is_err()
        && (host.len() > 253
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
    {
        return None;
    }
    let suffix = authority.as_str().strip_prefix(raw_host)?;
    let port = if suffix.is_empty() {
        443
    } else {
        suffix.strip_prefix(':')?.parse().ok()?
    };
    if port == 0 {
        return None;
    }
    let host_header = if port == 443 {
        HeaderValue::from_str(&raw_host.to_ascii_lowercase()).ok()?
    } else {
        HeaderValue::from_str(&format!("{}:{port}", raw_host.to_ascii_lowercase())).ok()?
    };
    Some((host, port, host_header))
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ProviderError {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
}

const fn error(status: StatusCode, code: &'static str, message: &'static str) -> ProviderError {
    ProviderError {
        status,
        code,
        message,
    }
}

const UNKNOWN_OPERATION: ProviderError = error(
    StatusCode::NOT_FOUND,
    "ResourceNotFoundException",
    "Unsupported provider operation",
);
const PROVIDER_DISABLED: ProviderError = error(
    StatusCode::NOT_IMPLEMENTED,
    "NotImplementedException",
    "No adapter is configured for this service",
);
const INVALID_TARGET: ProviderError = error(
    StatusCode::BAD_REQUEST,
    "ValidationException",
    "Invalid provider URI or query parameters",
);
const INVALID_REQUEST: ProviderError = error(
    StatusCode::BAD_REQUEST,
    "ValidationException",
    "Invalid provider request headers or body",
);
const ACCESS_DENIED: ProviderError = error(
    StatusCode::FORBIDDEN,
    "AccessDeniedException",
    "Provider operation is not authorized",
);
const REQUEST_TOO_LARGE: ProviderError = error(
    StatusCode::PAYLOAD_TOO_LARGE,
    "RequestEntityTooLargeException",
    "Provider request exceeds the size limit",
);
const PROVIDER_BUSY: ProviderError = error(
    StatusCode::SERVICE_UNAVAILABLE,
    "ServiceUnavailableException",
    "Provider adapter is busy",
);
const PROVIDER_TIMEOUT: ProviderError = error(
    StatusCode::GATEWAY_TIMEOUT,
    "GatewayTimeoutException",
    "Provider response timed out; the operation outcome is unknown",
);
const UPSTREAM_FAILURE: ProviderError = error(
    StatusCode::BAD_GATEWAY,
    "BadGatewayException",
    "Provider connection or response failed",
);
const CANNOT_SIGN: ProviderError = error(
    StatusCode::INTERNAL_SERVER_ERROR,
    "InternalFailureException",
    "Cannot sign provider request",
);
