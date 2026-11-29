//! Dedicated mTLS ingress for AWS IoT certificate credential requests.

mod sts;
#[cfg(test)]
mod tests;

use std::{
    convert::Infallible,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Body, Frame, Incoming, SizeHint},
    header,
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use mqx_broker::Broker;
use mqx_iot::role_aliases;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    ListenerProtocol, ServerError, TlsConfig,
    iot_endpoint::{https_authority_matches, parse_authority},
    tls::{ListenerAcceptor, acceptor_for},
};

const THING_HEADER: &str = "x-amzn-iot-thingname";
const MAX_CONNECTIONS: usize = 64;
const TLS_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);

type Ready = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    bind: SocketAddr,
    endpoint_address: String,
    certfile: PathBuf,
    keyfile: PathBuf,
    client_ca_file: PathBuf,
    sts: sts::FileConfig,
}

pub(crate) struct Config {
    address: Authority,
    bind: SocketAddr,
    acceptor: TlsAcceptor,
    sts: sts::Client,
}

impl Config {
    pub(crate) fn load(file: FileConfig, directory: &Path) -> Result<Self, &'static str> {
        let sts = sts::Client::load(file.sts, directory)?;
        Self::with_listener(
            file.bind,
            &file.endpoint_address,
            &TlsConfig {
                certfile: Some(directory.join(file.certfile)),
                keyfile: Some(directory.join(file.keyfile)),
                cafile: Some(directory.join(file.client_ca_file)),
                require_certificate: true,
                ..TlsConfig::default()
            },
            sts,
        )
    }

    fn with_listener(
        bind: SocketAddr,
        address: &str,
        tls: &TlsConfig,
        sts: sts::Client,
    ) -> Result<Self, &'static str> {
        let address =
            parse_authority(address).ok_or("Invalid credentials provider endpoint_address")?;
        if bind.port() == 0 || !tls.require_certificate || tls.cafile.is_none() {
            return Err(
                "Credentials provider requires a fixed nonzero bind port and an explicit client CA",
            );
        }
        // HttpApi intentionally strips client authentication from its TLS options.
        let Some(ListenerAcceptor::Rustls(acceptor)) =
            acceptor_for(bind.port(), ListenerProtocol::Mqtt, tls).map_err(
                |_| "Unable to load credentials provider TLS certificate, key or client CA",
            )?
        else {
            return Err("Credentials provider requires verified client TLS certificates");
        };
        Ok(Self {
            address,
            bind,
            acceptor,
            sts,
        })
    }

    pub(crate) fn address(&self) -> &Authority {
        &self.address
    }

    pub(crate) fn signer_access_key(&self) -> &str {
        self.sts.signer_access_key()
    }

    pub(crate) async fn bind(self) -> Result<Listener, ServerError> {
        let listener = TcpListener::bind(self.bind)
            .await
            .map_err(|source| ServerError::Bind {
                endpoint: self.bind.to_string(),
                source,
            })?;
        Ok(Listener {
            listener,
            acceptor: self.acceptor,
            state: Arc::new(State {
                address: self.address,
                sts: self.sts,
            }),
        })
    }
}

pub(crate) struct Listener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<State>,
}

impl Listener {
    pub(crate) async fn run(self, broker: Broker, ready: Ready) -> Result<(), ServerError> {
        let bind = self.listener.local_addr().map_err(|_| {
            ServerError::ListenerTask("Credentials provider listener address unavailable".into())
        })?;
        tracing::info!(%bind, "AWS IoT mTLS credentials listener opened");
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                result = self.listener.accept(), if clients.len() < MAX_CONNECTIONS => {
                    let stream = match result {
                        Ok((stream, _)) => stream,
                        Err(err) if matches!(err.kind(), io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted) => continue,
                        Err(err) => return Err(ServerError::ListenerTask(format!("Credentials provider listener: {err}"))),
                    };
                    clients.spawn(serve(stream, self.acceptor.clone(), self.state.clone(), broker.clone(), ready.clone()));
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
    }
}

struct State {
    address: Authority,
    sts: sts::Client,
}

async fn serve(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<State>,
    broker: Broker,
    ready: Ready,
) {
    let Ok(Ok(stream)) = timeout(TLS_TIMEOUT, acceptor.accept(stream)).await else {
        return;
    };
    // Only the verified leaf from this TLS stream is an identity. This listener
    // has no PROXY protocol, custom verifier, header fallback or TLS resumption override.
    let Some(leaf) = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .cloned()
    else {
        return;
    };
    let sni = stream.get_ref().1.server_name();
    if sni.is_some_and(|name| {
        !name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(state.address.host().trim_end_matches('.'))
    }) {
        return;
    }
    let sni = sni.is_some();
    let state = &*state;
    let leaf = leaf.as_ref();
    let broker = &broker;
    let ready = &*ready;
    let connection = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(16 * 1024)
        .max_headers(32)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |request| async move {
                let response = state
                    .request(request, leaf, sni, broker, ready)
                    .await
                    .unwrap_or_else(Failure::response);
                Ok::<_, Infallible>(response)
            }),
        );
    // Drop the request and STS socket as well if the client stops reading.
    let _ = timeout(HTTP_TIMEOUT, connection).await;
}

impl State {
    async fn request(
        &self,
        request: Request<Incoming>,
        leaf: &[u8],
        sni: bool,
        broker: &Broker,
        ready: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<Response<CredentialBody>, Failure> {
        let alias = request_alias(request.uri()).ok_or(Failure::Invalid)?;
        let headers = request.headers();
        let mut host = headers.get_all(header::HOST).iter();
        if request.method() != Method::GET
            || !host
                .next()
                .and_then(|v| v.to_str().ok())
                .is_some_and(|host| https_authority_matches(host, self.address.as_str()))
            || host.next().is_some()
            || !request.body().is_end_stream()
            || headers.keys().any(|header| {
                let name = header.as_str();
                matches!(
                    name,
                    "authorization"
                        | "content-encoding"
                        | "expect"
                        | "forwarded"
                        | "transfer-encoding"
                        | "upgrade"
                ) || name.starts_with("x-forwarded-")
                    || (name != THING_HEADER
                        && (name.starts_with("x-amzn-") || name.starts_with("x-amz-")))
            })
        {
            return Err(Failure::Invalid);
        }
        let mut thing = headers.get_all(THING_HEADER).iter();
        let thing_name = thing
            .next()
            .map(|v| {
                v.to_str()
                    .ok()
                    .filter(|v| role_aliases::valid_thing(v))
                    .ok_or(Failure::Invalid)
            })
            .transpose()?;
        if thing.next().is_some() {
            return Err(Failure::Invalid);
        }
        if !ready() {
            return Err(Failure::Unavailable);
        }
        let grant = broker
            .iot_role_alias_grant(leaf, thing_name, &alias, sni)
            .ok_or(Failure::Denied)?;
        let body = self.sts.assume(&alias, &grant).await?;
        Ok(json_response(StatusCode::OK, body))
    }
}

fn request_alias(uri: &Uri) -> Option<std::borrow::Cow<'_, str>> {
    if uri.scheme().is_some() || uri.authority().is_some() || uri.query().is_some() {
        return None;
    }
    let raw = uri
        .path()
        .strip_prefix("/role-aliases/")?
        .strip_suffix("/credentials")?;
    if raw.len() > 3 * 128 {
        return None;
    }
    let alias = percent_decode_str(raw).decode_utf8().ok()?;
    role_aliases::valid_name(&alias).then_some(alias)
}

// Full<Bytes>'s Debug would print the JSON, including temporary credentials.
struct CredentialBody(Full<Bytes>);

impl Body for CredentialBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.0).poll_frame(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }
}

fn json_response(status: StatusCode, body: Bytes) -> Response<CredentialBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(CredentialBody(Full::new(body)))
        .expect("static credentials provider response headers")
}

#[derive(Clone, Copy)]
enum Failure {
    Invalid,
    Denied,
    Unavailable,
    Sts,
    Timeout,
}

impl Failure {
    fn response(self) -> Response<CredentialBody> {
        let (status, body) = match self {
            Self::Invalid => (
                StatusCode::BAD_REQUEST,
                br#"{"message":"Invalid credentials request"}"#.as_slice(),
            ),
            Self::Denied => (
                StatusCode::FORBIDDEN,
                br#"{"message":"Credential request not authorized"}"#.as_slice(),
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                br#"{"message":"Credentials provider unavailable"}"#.as_slice(),
            ),
            Self::Sts => (
                StatusCode::BAD_GATEWAY,
                br#"{"message":"STS credential exchange failed"}"#.as_slice(),
            ),
            Self::Timeout => (
                StatusCode::GATEWAY_TIMEOUT,
                br#"{"message":"STS credential exchange timed out"}"#.as_slice(),
            ),
        };
        json_response(status, Bytes::from_static(body))
    }
}
