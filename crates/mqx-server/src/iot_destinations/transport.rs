use std::{
    fs::OpenOptions,
    io::Read as _,
    net::{SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    pin::Pin,
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{
    Method, Request, Uri,
    client::conn::http1,
    http::{header, uri::Authority},
};
use hyper_util::rt::TokioIo;
use mqx_iot::destinations;
use openssl::{
    hash::MessageDigest,
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::{X509, store::X509StoreBuilder},
};
use ring::digest::{self, Context};
use serde::Deserialize;
use serde_json::json;
use tokio::{
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_openssl::SslStream;

const MAX_CA_BYTES: u64 = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
const MESSAGE_TYPE: &str = "DestinationConfirmation";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BindingConfig {
    confirmation_url: String,
    certificate_sha256: String,
    ca_file: Option<PathBuf>,
    connect_loopback: Option<SocketAddrV4>,
}

pub(super) struct Binding {
    pub(super) uri: Uri,
    pub(super) identity: [u8; 32],
    pub(super) certificate_sha256: [u8; 32],
    tls: SslConnector,
    connect_loopback: Option<SocketAddrV4>,
}

impl Binding {
    pub(super) fn new(config: BindingConfig, base: &Path) -> Result<(String, Self), &'static str> {
        let uri = destinations::confirmation_uri(&config.confirmation_url)
            .ok_or("HTTP destination requires an exact canonical HTTPS confirmation URL")?;
        let certificate_sha256 = sha256_hex(&config.certificate_sha256)
            .ok_or("HTTP destination certificate_sha256 must be 64 hexadecimal characters")?;
        if config
            .connect_loopback
            .is_some_and(|addr| !addr.ip().is_loopback() || addr.port() == 0)
        {
            return Err(
                "HTTP destination connect_loopback requires a nonzero IPv4 loopback socket",
            );
        }
        let mut tls = SslConnector::builder(SslMethod::tls_client())
            .map_err(|_| "Cannot initialize HTTP destination TLS")?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(|_| "Cannot set HTTP destination TLS version floor")?;
        let mut identity = Context::new(&digest::SHA256);
        identity.update(b"MQExtended HTTP destination binding v1\0");
        identity.update(config.confirmation_url.as_bytes());
        identity.update(b"\0");
        identity.update(&certificate_sha256);
        if let Some(addr) = config.connect_loopback {
            identity.update(b"L");
            identity.update(&addr.ip().octets());
            identity.update(&addr.port().to_be_bytes());
        } else {
            identity.update(b"D");
        }
        if let Some(path) = config.ca_file {
            let pem = read_ca(&base.join(path)).ok_or("Cannot read HTTP destination CA file")?;
            let certificates =
                X509::stack_from_pem(&pem).map_err(|_| "Invalid HTTP destination CA file")?;
            if certificates.is_empty() {
                return Err("HTTP destination CA file is empty");
            }
            let mut store = X509StoreBuilder::new()
                .map_err(|_| "Cannot initialize private HTTP destination TLS trust")?;
            for certificate in certificates {
                store
                    .add_cert(certificate)
                    .map_err(|_| "Invalid HTTP destination CA file")?;
            }
            tls.set_cert_store(store.build());
            identity.update(b"C");
            identity.update(&pem);
        } else {
            identity.update(b"S");
        }
        let identity = identity.finish().as_ref().try_into().expect("SHA-256");
        Ok((
            config.confirmation_url,
            Self {
                uri,
                identity,
                certificate_sha256,
                tls: tls.build(),
                connect_loopback: config.connect_loopback,
            },
        ))
    }

    pub(super) async fn send(
        &self,
        listener: &Authority,
        arn: &str,
        token: &str,
        may_send: impl FnOnce() -> bool + Send,
    ) -> Result<(), ()> {
        timeout(TIMEOUT, self.exchange(listener, arn, token, may_send))
            .await
            .map_err(|_| ())?
    }

    async fn exchange(
        &self,
        listener: &Authority,
        arn: &str,
        token: &str,
        may_send: impl FnOnce() -> bool + Send,
    ) -> Result<(), ()> {
        let authority = self.uri.authority().expect("validated HTTPS authority");
        let host = authority.host();
        let stream = if let Some(addr) = self.connect_loopback {
            TcpStream::connect(addr).await.map_err(|_| ())?
        } else {
            // AWS's confirmation egress is IPv4, even for IPv6-capable destinations.
            connect_ipv4(host, authority.port_u16().unwrap_or(443)).await?
        };
        let ssl = self
            .tls
            .configure()
            .and_then(|config| config.into_ssl(host))
            .map_err(|_| ())?;
        let mut tls = SslStream::new(ssl, stream).map_err(|_| ())?;
        Pin::new(&mut tls).connect().await.map_err(|_| ())?;
        let certificate = tls.ssl().peer_certificate().ok_or(())?;
        let fingerprint = certificate
            .digest(MessageDigest::sha256())
            .map_err(|_| ())?;
        if fingerprint.as_ref() != self.certificate_sha256 {
            return Err(());
        }
        let (mut sender, connection) = http1::Builder::new()
            .max_headers(32)
            .max_buf_size(16 * 1024)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|_| ())?;
        let exchange = async {
            let path = self.uri.path().trim_end_matches('/');
            let body = serde_json::to_vec(&json!({
                "arn": arn,
                "confirmationToken": token,
                "enableUrl": format!("https://{listener}/confirmdestination/{token}"),
                "messageType": MESSAGE_TYPE,
            }))
            .map_err(|_| ())?;
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("{path}/?confirmationToken={token}"))
                .header(header::HOST, authority.as_str())
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-amz-rules-engine-message-type", MESSAGE_TYPE)
                .header("x-amz-rules-engine-destination-arn", arn)
                .body(Full::new(Bytes::from(body)))
                .map_err(|_| ())?;
            if !may_send() {
                return Err(());
            }
            let response = sender.send_request(request).await.map_err(|_| ())?;
            if !response.status().is_success() {
                return Err(());
            }
            // The response carries no authorization proof. Bound and discard it;
            // only the separately signed confirmation API consumes the challenge.
            Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|_| ())?;
            Ok(())
        };
        tokio::pin!(exchange, connection);
        tokio::select! {
            biased;
            result = &mut exchange => result,
            _ = &mut connection => exchange.await,
        }
    }
}

async fn connect_ipv4(host: &str, port: u16) -> Result<TcpStream, ()> {
    let resolved = lookup_host((host, port)).await.map_err(|_| ())?;
    for address in resolved.filter(SocketAddr::is_ipv4).take(16) {
        if let Ok(stream) = TcpStream::connect(address).await {
            return Ok(stream);
        }
    }
    Err(())
}

fn sha256_hex(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut output = [0; 32];
    for (i, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(output)
}

fn read_ca(path: &Path) -> Option<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut pem = Vec::new();
    file.take(MAX_CA_BYTES + 1).read_to_end(&mut pem).ok()?;
    (pem.len() as u64 <= MAX_CA_BYTES).then_some(pem)
}
