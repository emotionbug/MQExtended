//! Operator-configured synchronous Lambda Invoke over verified HTTPS.

use std::{
    path::{Path, PathBuf},
    pin::Pin,
    time::Duration,
};

use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, StatusCode, Uri, body::Body, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use mqx_iot::sigv4::{self, Credential};
use openssl::{
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::store::X509StoreBuilder,
};
use percent_encoding::{CONTROLS, utf8_percent_encode};
use serde::Deserialize;
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_openssl::SslStream;

use crate::iot_endpoint::parse_authority;

const DEPTH: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialEnv {
    access_key_id_env: String,
    secret_access_key_env: String,
    session_token_env: Option<String>,
}

pub(crate) struct Transport {
    host: String,
    port: u16,
    authority: header::HeaderValue,
    region: String,
    credential: Credential,
    tls: SslConnector,
    in_flight: Semaphore,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InvokeError {
    Unbound,
    Busy,
    Unavailable,
    InvalidResponse,
}

/// The caller must first validate the exact qualified or unqualified function ARN.
pub(crate) fn invocation_uri(arn: &str) -> Uri {
    const ENCODE: &percent_encoding::AsciiSet = &CONTROLS.add(b':').add(b'$');
    // Botocore URI-encodes the ARN exactly once on the wire. SigV4 canonicalization
    // then escapes the encoded colon and dollar signs.
    let function = utf8_percent_encode(arn, ENCODE);
    format!("/2015-03-31/functions/{function}/invocations")
        .parse()
        .expect("validated Lambda ARN")
}

impl Transport {
    pub(crate) fn load(
        origin: &str,
        region: String,
        ca_file: Option<PathBuf>,
        credentials: CredentialEnv,
        directory: &Path,
        mut env: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self, &'static str> {
        let invalid_origin = "Lambda origin must be an exact HTTPS authority without a path, query or user information";
        if origin.len() > 512 || origin.contains(['?', '#', '@', '%', '\\']) {
            return Err(invalid_origin);
        }
        let uri: Uri = origin.parse().map_err(|_| invalid_origin)?;
        if uri.scheme_str() != Some("https") || uri.path() != "/" {
            return Err(invalid_origin);
        }
        let authority = parse_authority(uri.authority().ok_or(invalid_origin)?.as_str())
            .ok_or(invalid_origin)?;
        let host = authority
            .host()
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        if host.ends_with('.') {
            return Err(invalid_origin);
        }
        let names = [
            &credentials.access_key_id_env,
            &credentials.secret_access_key_env,
        ];
        let invalid_credentials =
            "Lambda signing credentials require separate explicitly named environment variables";
        let valid_env = |name: &str| {
            name.len() <= 128
                && name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        };
        if names[0] == names[1]
            || names.into_iter().any(|n| !valid_env(n))
            || credentials
                .session_token_env
                .as_ref()
                .is_some_and(|n| names.contains(&n) || !valid_env(n))
        {
            return Err(invalid_credentials);
        }
        let mut secret = |name: &str| {
            env(name).filter(|s| {
                (1..=4096).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
            })
        };
        let access_key = secret(names[0])
            .filter(|s| {
                (16..=128).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            })
            .ok_or(invalid_credentials)?;
        let secret_key = secret(names[1]).ok_or(invalid_credentials)?;
        let session_token = credentials
            .session_token_env
            .as_deref()
            .map(|name| secret(name).ok_or(invalid_credentials))
            .transpose()?;
        let mut tls = SslConnector::builder(SslMethod::tls_client())
            .map_err(|_| "Cannot initialize Lambda TLS trust")?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(|_| "Cannot set Lambda TLS version floor")?;
        if let Some(ca_file) = ca_file {
            let ca_file = directory.join(ca_file);
            let ca_file = ca_file
                .to_str()
                .filter(|path| !path.contains('\0'))
                .ok_or("Cannot load configured Lambda CA file")?;
            let roots = X509StoreBuilder::new()
                .map_err(|_| "Cannot initialize private Lambda TLS trust")?;
            tls.set_cert_store(roots.build());
            tls.set_ca_file(ca_file)
                .map_err(|_| "Cannot load configured Lambda CA file")?;
        }
        Ok(Self {
            host,
            port: authority.port_u16().unwrap_or(443),
            authority: header::HeaderValue::from_str(authority.as_str())
                .map_err(|_| invalid_origin)?,
            region,
            credential: Credential {
                access_key,
                secret_key,
                session_token,
            },
            tls: tls.build(),
            in_flight: Semaphore::new(DEPTH),
        })
    }

    pub(crate) fn access_key(&self) -> &str {
        &self.credential.access_key
    }

    pub(crate) async fn invoke(
        &self,
        uri: &Uri,
        event: Vec<u8>,
        response_limit: usize,
    ) -> Result<Bytes, InvokeError> {
        let _permit = self
            .in_flight
            .try_acquire()
            .map_err(|_| InvokeError::Busy)?;
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::HOST, self.authority.clone())
            .header(header::CONNECTION, "close")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-amz-invocation-type", "RequestResponse")
            .body(())
            .map_err(|_| InvokeError::Unavailable)?;
        sigv4::sign(
            &Method::POST,
            uri,
            request.headers_mut(),
            &event,
            &self.credential,
            Utc::now(),
            &self.region,
            "lambda",
        )
        .map_err(|_| InvokeError::Unavailable)?;
        timeout(
            TIMEOUT,
            self.exchange(
                request.map(|()| Full::new(Bytes::from(event))),
                response_limit,
            ),
        )
        .await
        .map_err(|_| InvokeError::Unavailable)?
    }

    async fn exchange(
        &self,
        request: Request<Full<Bytes>>,
        response_limit: usize,
    ) -> Result<Bytes, InvokeError> {
        let stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|_| InvokeError::Unavailable)?;
        let ssl = self
            .tls
            .configure()
            .and_then(|tls| tls.into_ssl(&self.host))
            .map_err(|_| InvokeError::Unavailable)?;
        let mut stream = SslStream::new(ssl, stream).map_err(|_| InvokeError::Unavailable)?;
        Pin::new(&mut stream)
            .connect()
            .await
            .map_err(|_| InvokeError::Unavailable)?;
        let (mut sender, connection) = http1::Builder::new()
            .max_headers(32)
            .max_buf_size(16 * 1024)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| InvokeError::Unavailable)?;
        let exchange = async {
            let reply = sender
                .send_request(request)
                .await
                .map_err(|_| InvokeError::Unavailable)?;
            if reply.status() != StatusCode::OK {
                return Err(InvokeError::Unavailable);
            }
            if reply.headers().contains_key("x-amz-function-error")
                || reply.headers().contains_key(header::CONTENT_ENCODING)
                || reply.body().size_hint().lower() > response_limit as u64
            {
                return Err(InvokeError::InvalidResponse);
            }
            Limited::new(reply.into_body(), response_limit)
                .collect()
                .await
                .map(|value| value.to_bytes())
                .map_err(|_| InvokeError::InvalidResponse)
        };
        tokio::pin!(exchange);
        tokio::select! {
            biased;
            response = &mut exchange => response,
            _ = connection => exchange.await,
        }
    }
}
