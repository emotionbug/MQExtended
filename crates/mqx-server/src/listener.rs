use std::{
    collections::HashMap,
    fmt::Display,
    fs,
    future::{Future, pending},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

#[cfg(unix)]
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
    sync::Mutex,
};

use mqx_broker::{ControlInventory, ControlListener};
use mqx_proxy::{PROXY_HEADER_TIMEOUT, ProxyOptions};
use mqx_ws::WsOptions;
#[cfg(not(any(target_os = "android", target_os = "linux")))]
use socket2::SockRef;
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
#[cfg(not(unix))]
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::{
    io::{Interest, unix::AsyncFd},
    net::{TcpStream, UnixStream},
};
use tokio::{
    net::lookup_host,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::{Instant, timeout_at},
};

use crate::{
    ConnectionStream, IotEndpoint, ListenerConfig, ListenerProtocol, ServerConfig, ServerError,
    SocketDomain,
    iot_authorizer::{self, Listener as IotAuthorizer},
    iot_domains,
    iot_websocket::{self, IotWebsocket},
    tls::{self, ListenerAcceptor},
    transport::{self, PeerAddress, SocketStream},
};

const ACCEPT_RETRY_MIN: Duration = Duration::from_millis(100);
const ACCEPT_RETRY_MAX: Duration = Duration::from_secs(5);

#[derive(Default)]
struct AcceptBackoff(Option<(Instant, Duration)>);

impl AcceptBackoff {
    fn failed(&mut self) -> bool {
        let first = self.0.is_none();
        let delay = self.0.map_or(ACCEPT_RETRY_MIN, |(_, last)| {
            (last * 2).min(ACCEPT_RETRY_MAX)
        });
        self.0 = Some((Instant::now() + delay, delay));
        first
    }
}

#[derive(Clone, Debug)]
pub struct AuthorizerIdentity(pub(crate) Arc<dyn mqx_broker::IotAuthenticator>);

impl PartialEq for AuthorizerIdentity {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for AuthorizerIdentity {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertIdentity {
    None,
    /// Identity from the client's certificate on the locally verified TLS connection.
    Username(String),
    /// A client certificate on the locally verified TLS connection, with no
    /// username mapping; CONNECT credentials still authenticate the client.
    Presented,
    /// Leaf of a locally verified mTLS chain; the broker checks current enrollment separately.
    IotCertificate {
        der: Box<[u8]>,
        has_sni: bool,
    },
    IotFleetCertificate {
        der: Box<[u8]>,
        has_sni: bool,
        provisioning: crate::iot_provisioning::Identity,
    },
    /// A certificate policy target authenticated by the AWS IoT WebSocket upgrade.
    IotDevice {
        target: String,
    },
    IotAuthorizer(AuthorizerIdentity),
    /// Common Name asserted by the upstream PROXY peer, not locally authenticated.
    ForwardedUsername(String),
    /// The transport is valid, but the broker must refuse CONNECT as bad credentials.
    MissingOrInvalid,
}

impl CertIdentity {
    pub fn into_broker(self, broker: &mqx_broker::Broker) -> mqx_broker::CertIdentity {
        use mqx_broker::CertIdentity as Identity;

        match self {
            Self::None => Identity::None,
            Self::Username(name) => Identity::Username(name),
            Self::Presented => Identity::Presented,
            Self::ForwardedUsername(name) => Identity::ForwardedUsername(name),
            Self::IotCertificate { der, has_sni } => broker
                .iot_certificate_target_with_sni(&der, has_sni)
                .map_or(Identity::MissingOrInvalid, |target| Identity::IotDevice {
                    target,
                }),
            Self::IotFleetCertificate {
                der,
                has_sni,
                provisioning,
            } => provisioning.resolve(broker, &der, has_sni),
            Self::IotDevice { target } => Identity::IotDevice { target },
            Self::IotAuthorizer(authorizer) => Identity::IotAuthorizer(authorizer.0),
            Self::MissingOrInvalid => Identity::MissingOrInvalid,
        }
    }
}

#[derive(Debug)]
pub struct Connection {
    pub stream: ConnectionStream,
    pub listener: Arc<ListenerConfig>,
    /// Position of `listener` in [`ServerConfig::listeners`].
    pub listener_index: usize,
    /// Effective source IP address; direct and proxied Unix peers have no IP address.
    pub peer_addr: Option<SocketAddr>,
    /// The shared initial keepalive begins at socket accept, before any upgrade.
    pub accepted_at: Instant,
    pub cert_identity: CertIdentity,
    /// Mosquitto's `context->address` where it is not the inet_ntop form of
    /// `peer_addr`: a Unix socket path or a PROXY v1 source token as sent.
    pub peer_text: Option<String>,
    /// The negotiated TLS version and OpenSSL cipher name, when this listener
    /// terminated TLS itself.
    pub tls: Option<(String, String)>,
    /// Kernel-observed addresses for direct TLS IoT device transports.
    pub iot_socket: Option<mqx_broker::IotSocketInfo>,
}

pub struct Server {
    listeners: Vec<BoundListener>,
    memory_high_watermark: u64,
    global_limit: Option<Arc<Semaphore>>,
    set_tcp_nodelay: bool,
    connection_messages: bool,
    observed_broker: Option<mqx_broker::Broker>,
    watchdog: Option<Duration>,
    last_iteration: watch::Sender<Instant>,
}

/// Non-terminating events dispatched by the listener loop.
pub enum BrokerSignal {
    Reload,
    Backup,
    Diagnostics,
    Rotate,
    /// The service manager's watchdog period elapsed; see [`Server::with_watchdog`].
    Watchdog,
    /// Check for stable changes to password and ACL files.
    PolicyCheck,
}

struct BoundListener {
    sockets: Vec<ListeningSocket>,
    options: Arc<ListenerOptions>,
    certificate: Option<CertificateFingerprint>,
}

#[cfg(unix)]
type TcpListeningSocket = AsyncFd<Socket>;
#[cfg(not(unix))]
type TcpListeningSocket = TcpListener;

enum ListeningSocket {
    Tcp(TcpListeningSocket),
    #[cfg(unix)]
    Unix {
        _path: UnixSocketPath,
        socket: AsyncFd<Socket>,
    },
}

impl ListeningSocket {
    async fn accept(
        &self,
        budget: Option<&Arc<Semaphore>>,
        retry: Option<Instant>,
    ) -> io::Result<(
        SocketStream,
        Option<SocketAddr>,
        Option<OwnedSemaphorePermit>,
    )> {
        if let Some(retry) = retry {
            tokio::time::sleep_until(retry).await;
        }
        match self {
            #[cfg(unix)]
            Self::Tcp(socket) => {
                let (stream, address, permit) = accept_ready(socket, budget).await?;
                let address = address.as_socket().ok_or(io::ErrorKind::InvalidData)?;
                Ok((
                    SocketStream::Tcp(TcpStream::from_std(stream.into())?),
                    Some(address),
                    permit,
                ))
            }
            #[cfg(not(unix))]
            Self::Tcp(socket) => {
                let _ = budget; // Unix applies the file-descriptor budget.
                let (stream, address) = socket.accept().await?;
                Ok((SocketStream::Tcp(stream), Some(address), None))
            }
            #[cfg(unix)]
            Self::Unix { socket, .. } => {
                let (stream, _, permit) = accept_ready(socket, budget).await?;
                Ok((
                    SocketStream::Unix(UnixStream::from_std(stream.into())?),
                    None,
                    permit,
                ))
            }
        }
    }
}

#[cfg(unix)]
async fn accept_ready(
    socket: &AsyncFd<Socket>,
    budget: Option<&Arc<Semaphore>>,
) -> io::Result<(Socket, socket2::SockAddr, Option<OwnedSemaphorePermit>)> {
    loop {
        // An idle socket must not reserve capacity at the expense of a
        // listener with pending clients. Wait for readiness, then reserve
        // before the kernel allocates a client descriptor.
        let mut ready = socket.readable().await?;
        let permit = match budget {
            Some(budget) => Some(budget.clone().acquire_owned().await.expect("live budget")),
            None => {
                // AsyncFd::readable itself does not consume Tokio's budget.
                tokio::task::coop::consume_budget().await;
                None
            }
        };
        let Ok(accepted) = ready.try_io(|socket| {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                socket
                    .get_ref()
                    .accept4(nix::libc::SOCK_NONBLOCK | nix::libc::SOCK_CLOEXEC)
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let (stream, address) = socket.get_ref().accept()?;
                stream.set_nonblocking(true)?;
                Ok((stream, address))
            }
        }) else {
            continue; // Stale readiness: release the reservation before waiting.
        };
        let (stream, address) = accepted?;
        return Ok((stream, address, permit));
    }
}

fn tcp_listener_address(socket: &TcpListeningSocket) -> io::Result<SocketAddr> {
    #[cfg(unix)]
    {
        socket
            .get_ref()
            .local_addr()?
            .as_socket()
            .ok_or(io::ErrorKind::InvalidData.into())
    }
    #[cfg(not(unix))]
    socket.local_addr()
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "Tokio requires an explicit descriptor lifetime guarantee"
)]
fn register_accept(socket: Socket) -> io::Result<AsyncFd<Socket>> {
    // SAFETY: Socket owns a valid open descriptor and moves into the AsyncFd.
    // We never replace the socket or call get_mut, so as_raw_fd() returns the
    // same open descriptor until the AsyncFd is dropped.
    unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }.map_err(io::Error::from)
}

struct ListenerOptions {
    config: Arc<ListenerConfig>,
    index: usize,
    limit: Option<Arc<Semaphore>>,
    live: watch::Sender<LiveTls>,
    websockets: Option<WsOptions>,
    iot_websocket: Option<IotWebsocket>,
    iot_authorizer: Option<IotAuthorizer>,
    iot_provisioning: Option<crate::iot_provisioning::Identity>,
    iot_domain: Option<mqx_iot::domains::Binding>,
    iot_jitr: Option<crate::iot_jitr::Gate>,
    reserved_domains: Option<Arc<[mqx_iot::domains::Binding]>>,
}

/// Listener settings Mosquitto reads from the listener on every connection,
/// so a configuration reload changes them for new connections.
#[derive(Clone)]
struct LiveTls {
    acceptor: Option<ListenerAcceptor>,
    tls: Arc<crate::TlsConfig>,
    proxy: Option<ProxyOptions>,
}

#[derive(PartialEq, Eq)]
struct CertificateFingerprint {
    files: [Option<CertificateFileMetadata>; 5],
    ca_entries: HashMap<(u32, u32), Option<CertificateFileMetadata>>,
}

#[derive(PartialEq, Eq)]
struct CertificateFileMetadata {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

fn certificate_file_metadata(path: &Path) -> Option<CertificateFileMetadata> {
    let metadata = fs::metadata(path).ok()?;
    Some(CertificateFileMetadata {
        len: metadata.len(),
        modified: metadata.modified().ok(),
        #[cfg(unix)]
        identity: (
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ),
    })
}

fn certificate_fingerprint(tls: &crate::TlsConfig) -> CertificateFingerprint {
    CertificateFingerprint {
        files: [
            tls.certfile.as_deref(),
            tls.keyfile.as_deref(),
            tls.cafile.as_deref(),
            tls.capath.as_deref(),
            tls.crlfile.as_deref(),
        ]
        .map(|path| certificate_file_metadata(path?)),
        // Follow hashed CA links as well as watching their parent directory:
        // replacing a target outside capath does not change the directory.
        ca_entries: tls
            .capath
            .as_deref()
            .and_then(|directory| tls::capath_entries(directory).ok())
            .and_then(|entries| {
                entries
                    .map(|entry| {
                        entry.map(|(hash, index, path)| {
                            ((hash, index), certificate_file_metadata(&path))
                        })
                    })
                    .collect::<Result<_, _>>()
                    .ok()
            })
            .unwrap_or_default(),
    }
}

/// Replaces certificates and per-connection TLS options on bound listeners
/// without rebinding sockets.
pub struct CertificateReloader {
    listeners: Vec<CertificateWatch>,
}

struct CertificateWatch {
    listener: Arc<ListenerOptions>,
    desired: Arc<crate::TlsConfig>,
    proxy: Option<ProxyOptions>,
    loaded: Option<CertificateFingerprint>,
    failed: bool,
}

impl CertificateWatch {
    fn new(listener: Arc<ListenerOptions>, loaded: Option<CertificateFingerprint>) -> Self {
        let LiveTls { tls, proxy, .. } = listener.live.borrow().clone();
        Self {
            listener,
            desired: tls,
            proxy,
            loaded,
            failed: false,
        }
    }

    fn refresh(&mut self, sampled: Option<CertificateFingerprint>) {
        // Mosquitto src/listeners.c: listeners__reload_all_certificates
        // reloads existing TLS contexts; it does not enable TLS on a plain
        // listener. Keep using the old context until a new one is complete.
        let acceptor = if sampled.is_some() {
            let config = &self.listener.config;
            let next = match &self.listener.iot_domain {
                Some(domain) => tls::domain_acceptor(config.port, &self.desired, domain)
                    .map(|acceptor| Some(ListenerAcceptor::Rustls(acceptor))),
                None => tls::acceptor_for(config.port, config.protocol, &self.desired),
            };
            match next {
                Ok(acceptor) => acceptor,
                Err(error) => {
                    if !std::mem::replace(&mut self.failed, true) {
                        tracing::error!("Certificate reload failed: {error}");
                    }
                    return;
                }
            }
        } else {
            None
        };
        let acceptor = if self.listener.iot_authorizer.is_some() {
            let websocket = self.listener.websockets.is_some();
            let Some(acceptor) = IotAuthorizer::configure(acceptor, websocket) else {
                tracing::error!(
                    "Cannot replace AWS IoT custom authorizer TLS with incompatible settings"
                );
                return;
            };
            Some(acceptor)
        } else {
            acceptor
        };
        self.listener.live.send_replace(LiveTls {
            acceptor,
            tls: self.desired.clone(),
            proxy: self.proxy,
        });
        self.loaded = sampled;
        self.failed = false;
    }

    fn refresh_changed(&mut self) {
        if let Some(old) = &self.loaded {
            let sampled = certificate_fingerprint(&self.desired);
            if self.failed || old != &sampled {
                if !self.failed {
                    tracing::info!("Listener certificate files changed; reloading certificates.");
                }
                self.refresh(Some(sampled));
            }
        }
    }
}

impl CertificateReloader {
    fn refresh_changed(&mut self) {
        for listener in &mut self.listeners {
            listener.refresh_changed();
        }
    }

    /// Apply listener TLS settings from a successfully parsed configuration.
    /// With no new configuration, reread the most recently selected paths.
    pub fn refresh(&mut self, fresh: Option<&ServerConfig>) {
        for watch in &mut self.listeners {
            if let Some(fresh) = fresh {
                let listener = &fresh.listeners[watch.listener.index];
                let new = &listener.tls;
                if watch.listener.iot_domain.is_some()
                    && !listener.aws_iot_domain.as_ref().is_some_and(|domain| {
                        Some(domain) == watch.listener.config.aws_iot_domain.as_ref()
                            && domain.permits_listener(listener)
                            && listener.aws_iot_websocket == watch.listener.config.aws_iot_websocket
                    })
                {
                    tracing::error!("Cannot replace AWS IoT domain TLS with incompatible settings");
                    continue;
                }
                if watch.listener.iot_websocket.is_some() && !IotWebsocket::can_use_tls(new) {
                    tracing::error!(
                        "Cannot replace AWS IoT WebSocket listener TLS with incompatible settings"
                    );
                    continue;
                }
                if watch.listener.iot_authorizer.is_some() && !IotAuthorizer::can_use_tls(new) {
                    tracing::error!(
                        "Cannot replace AWS IoT custom authorizer TLS with incompatible settings"
                    );
                    continue;
                }
                let tls = Arc::make_mut(&mut watch.desired);
                // Mosquitto src/conf.c: config__read_file_core keeps a path the
                // reloaded file omits; listener__set_defaults resets the flags.
                for (active, next) in [
                    (&mut tls.certfile, &new.certfile),
                    (&mut tls.keyfile, &new.keyfile),
                    (&mut tls.crlfile, &new.crlfile),
                ] {
                    if next.is_some() && active != next {
                        active.clone_from(next);
                    }
                }
                tls.require_certificate = new.require_certificate;
                tls.use_identity_as_username = new.use_identity_as_username;
                tls.use_subject_as_username = new.use_subject_as_username;
                tls.disable_client_cert_date_checks = new.disable_client_cert_date_checks;
                if let Some(proxy) = &mut watch.proxy {
                    proxy.require_certificate = new.require_certificate;
                    proxy.use_identity_as_username = new.use_identity_as_username;
                }
            }
            let sampled = watch
                .loaded
                .as_ref()
                .map(|_| certificate_fingerprint(&watch.desired));
            watch.refresh(sampled);
        }
    }
}

impl Server {
    /// Resolves hosts, builds TLS state, and binds all sockets before serving any clients.
    pub async fn bind(config: &ServerConfig) -> Result<Self, ServerError> {
        Self::bind_with_iot(config, None).await
    }

    /// Bind all configured listeners, including dedicated AWS IoT WebSocket
    /// listeners. Supply the corresponding broker through `with_broker_observation`
    /// before serving so those listeners can verify current certificate enrollment.
    pub async fn bind_with_iot(
        config: &ServerConfig,
        endpoint: Option<&IotEndpoint>,
    ) -> Result<Self, ServerError> {
        let mut listeners = Vec::new();
        let mut first_failure = None;
        let domain_catalog: Option<Arc<[_]>> = endpoint
            .map(IotEndpoint::domain_catalog)
            .filter(|catalog| !catalog.is_empty())
            .map(Arc::from);
        if config.local_only {
            tracing::warn!(
                "Starting in local only mode. Connections will only be possible from clients running on this machine."
            );
            // Mosquitto src/listeners.c: listeners__start_local_only.
            tracing::warn!(
                "Create a configuration file which defines a listener to allow remote access."
            );
            tracing::warn!(
                "For more details see https://mosquitto.org/documentation/authentication-methods/"
            );
        }
        for (index, listener) in config.listeners.iter().enumerate() {
            let http = listener.protocol == ListenerProtocol::HttpApi;
            // Mosquitto src/listeners.c: listeners__start_local_only starts
            // the optional HTTP endpoint only after an MQTT socket has opened.
            if config.local_only && http && listeners.is_empty() {
                break;
            }
            let iot_websocket = IotWebsocket::for_listener(listener, endpoint)?;
            let iot_authorizer = IotAuthorizer::for_listener(listener, endpoint)?;
            let iot_provisioning =
                crate::iot_provisioning::Identity::for_listener(listener, endpoint);
            let jitr = listener.tls.aws_iot_jitr.as_ref();
            if jitr.is_some() && endpoint.is_none() {
                return Err(ServerError::Arguments(
                    "aws_iot_jitr requires a local IoT endpoint.".into(),
                ));
            }
            let iot_domain = if listener.aws_iot_domain.is_some() {
                let invalid = || {
                    ServerError::Arguments(
                    "AWS IoT MQTT domain must be present in the endpoint's TLS binding catalog.".into(),
                )
                };
                let endpoint = endpoint.ok_or_else(invalid)?;
                let (region, account) = endpoint.namespace();
                let binding = iot_domains::listener_binding(listener, &region, &account)?
                    .ok_or_else(invalid)?;
                if !endpoint.has_domain_binding(&binding) {
                    return Err(invalid());
                }
                Some(binding)
            } else {
                None
            };
            let reserved_domains = if iot_domain.is_none() {
                let catalog = domain_catalog.as_deref().unwrap_or_default();
                if let Some(authority) = listener
                    .aws_iot_websocket
                    .as_ref()
                    .or(listener.aws_iot_authorizer.as_ref())
                    && crate::iot_endpoint::parse_authority(authority).is_some_and(|authority| {
                        iot_domains::reserved(Some(authority.host()), catalog)
                    })
                {
                    return Err(ServerError::Arguments(
                        "A dedicated AWS IoT domain hostname cannot be reused by a default IoT listener.".into(),
                    ));
                }
                if jitr.is_some_and(|jitr| iot_domains::reserved(Some(&jitr.sni), catalog)) {
                    return Err(ServerError::Arguments(
                        "A dedicated AWS IoT domain hostname cannot be reused by an unbound JITR listener.".into(),
                    ));
                }
                if listener.tls.aws_iot_certificate || iot_websocket.is_some() {
                    domain_catalog.clone()
                } else {
                    None
                }
            } else {
                None
            };
            let proxy = if http {
                None
            } else {
                listener.proxy_options()?
            };
            let websockets =
                (listener.protocol == ListenerProtocol::Websockets).then(|| WsOptions {
                    packet_buffer_size: config.limits.packet_buffer_size,
                    origins: listener.websockets_origins.clone(),
                });
            // Sample before loading TLS material, so a renewal during startup
            // is not mistaken for the set already loaded in the acceptor.
            let certificate = (listener.tls.certfile.is_some()
                && (!http || listener.tls.keyfile.is_some()))
            .then(|| certificate_fingerprint(&listener.tls));
            // Mosquitto src/listeners.c: listeners__start ignores
            // http_api__start's result, so an HTTP listener that cannot load
            // its certificate, resolve its host or bind is skipped.
            let tls_acceptor = match &iot_domain {
                Some(domain) => tls::domain_acceptor(listener.port, &listener.tls, domain)
                    .map(|acceptor| Some(ListenerAcceptor::Rustls(acceptor))),
                None => tls::acceptor(listener),
            };
            let acceptor = match tls_acceptor {
                Ok(acceptor) => acceptor,
                Err(error) if http => {
                    tracing::error!("{error}");
                    continue;
                }
                Err(error) => return Err(error),
            };
            let acceptor = if iot_authorizer.is_some() {
                Some(
                    IotAuthorizer::configure(acceptor, websockets.is_some()).ok_or_else(|| {
                        ServerError::Tls {
                            port: listener.port,
                            message: "AWS IoT custom authorizer requires direct rustls TLS".into(),
                        }
                    })?,
                )
            } else {
                acceptor
            };
            let mut sockets = Vec::new();
            // Mosquitto src/net.c: net__socket_listen selects AF_UNIX for port 0;
            // src/http_api.c: http_api__start uses its separate TCP bind path.
            if let Some(path) = listener.unix_socket_path.as_deref()
                && listener.port == 0
                && !http
            {
                sockets.push(bind_unix_socket(path).map_err(|source| ServerError::Bind {
                    endpoint: path.display().to_string(),
                    source,
                })?);
            } else {
                let addresses = match listener_addresses(listener, config.local_only).await {
                    Ok(addresses) => addresses,
                    Err(error) if http => {
                        tracing::error!("Unable to start http api listener ({error}).");
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                for address in addresses {
                    let dual_stack = http && listener.host.is_none();
                    // Mosquitto src/listeners.c: built-in websockets share
                    // net.c's IPv4/IPv6 socket path, unlike libwebsockets.
                    if !http {
                        tracing::info!(
                            "Opening {} listen socket on port {}.",
                            if address.is_ipv4() { "ipv4" } else { "ipv6" },
                            address.port()
                        );
                    }
                    match bind_socket(address, dual_stack) {
                        Ok(socket) => {
                            if http {
                                tracing::info!(
                                    "Opening http api listen socket on port {}.",
                                    address.port()
                                );
                            }
                            sockets.push(ListeningSocket::Tcp(socket));
                        }
                        // http_api.c: http_api__start does not log
                        // MHD_start_daemon failing to bind.
                        Err(_) if http => {}
                        Err(source) => {
                            let unavailable_family = source.kind() == io::ErrorKind::Unsupported;
                            let error = ServerError::Bind {
                                endpoint: address.to_string(),
                                source,
                            };
                            if !config.local_only && !unavailable_family {
                                return Err(error);
                            }
                            tracing::warn!("{error}");
                            first_failure.get_or_insert(error);
                        }
                    }
                }
            }
            if !sockets.is_empty() {
                let (live, _) = watch::channel(LiveTls {
                    acceptor,
                    tls: Arc::new(listener.tls.clone()),
                    proxy,
                });
                listeners.push(BoundListener {
                    sockets,
                    certificate,
                    options: Arc::new(ListenerOptions {
                        config: Arc::new(listener.clone()),
                        index,
                        limit: (!http && listener.max_connections > 0)
                            .then(|| Arc::new(Semaphore::new(listener.max_connections))),
                        live,
                        websockets,
                        iot_websocket,
                        iot_authorizer,
                        iot_provisioning,
                        iot_domain,
                        iot_jitr: jitr.map(|_| {
                            crate::iot_jitr::Gate::new(
                                endpoint.and_then(IotEndpoint::fleet_service).cloned(),
                            )
                        }),
                        reserved_domains,
                    }),
                });
            } else if !config.local_only && !http {
                return Err(first_failure.expect("no address bound"));
            }
        }
        // Mosquitto src/listeners.c: listeners__start counts only MQTT
        // sockets; the HTTP API alone does not keep the broker running.
        if listeners
            .iter()
            .all(|listener| listener.options.config.protocol == ListenerProtocol::HttpApi)
        {
            return Err(first_failure.unwrap_or_else(|| {
                ServerError::Arguments(
                    "Error: Unable to start any listening sockets, exiting.".into(),
                )
            }));
        }
        Ok(Self {
            listeners,
            memory_high_watermark: config.limits.memory_high_watermark,
            global_limit: (config.limits.global_max_connections > 0)
                .then(|| Arc::new(Semaphore::new(config.limits.global_max_connections))),
            set_tcp_nodelay: config.set_tcp_nodelay,
            connection_messages: config.log.connection_messages,
            observed_broker: None,
            watchdog: None,
            last_iteration: watch::Sender::new(Instant::now()),
        })
    }

    /// Emit [`BrokerSignal::Watchdog`] from the serve loop, first one second
    /// after `ready` and then every `period`, so a stalled loop stops pinging.
    pub fn with_watchdog(mut self, period: Option<Duration>) -> Self {
        self.watchdog = period;
        self
    }

    pub fn with_broker_observation(mut self, broker: mqx_broker::Broker) -> Self {
        self.observed_broker = Some(broker);
        self
    }

    pub(crate) fn watch_serve_loop(&self) -> watch::Receiver<Instant> {
        self.last_iteration.subscribe()
    }

    /// Returns the bound TCP addresses; Unix listeners are identified by their paths.
    pub fn local_addrs(&self) -> impl Iterator<Item = io::Result<SocketAddr>> + '_ {
        self.listeners
            .iter()
            .flat_map(|listener| listener.sockets.iter())
            .filter_map(|socket| match socket {
                ListeningSocket::Tcp(socket) => Some(tcp_listener_address(socket)),
                #[cfg(unix)]
                ListeningSocket::Unix { .. } => None,
            })
    }

    pub(crate) fn listener_socket_count(&self, index: usize) -> usize {
        self.listeners
            .iter()
            .find(|listener| listener.options.index == index)
            .map_or(0, |listener| listener.sockets.len())
    }

    /// Snapshot of the listeners and plugins the broker control API can expose.
    pub fn control_inventory(&self, config: &ServerConfig) -> ControlInventory {
        let mut listeners = Vec::with_capacity(self.listeners.len());
        for bound in &self.listeners {
            let listener = &bound.options.config;
            // src/listeners.c: listeners__start_local_only adds a config entry
            // for each successful IPv4 or IPv6 loopback socket.
            if config.local_only && listener.protocol == ListenerProtocol::Mqtt {
                for address in bound.sockets.iter().filter_map(|socket| match socket {
                    ListeningSocket::Tcp(socket) => tcp_listener_address(socket).ok(),
                    #[cfg(unix)]
                    ListeningSocket::Unix { .. } => None,
                }) {
                    listeners.push(ControlListener {
                        port: address.port(),
                        protocol: Some("mqtt"),
                        bind_address: Some(address.ip().to_string()),
                        socket_path: None,
                        tls: false,
                    });
                }
                continue;
            }
            // src/broker_control.c: add_listener reports ssl_ctx, not whether
            // an HTTP listener serves HTTPS through its separate TLS stack.
            let protocol = match listener.protocol {
                ListenerProtocol::Mqtt => Some("mqtt"),
                ListenerProtocol::Websockets => Some("mqtt+websockets"),
                ListenerProtocol::HttpApi => None,
            };
            listeners.push(ControlListener {
                port: listener.port,
                protocol,
                bind_address: listener.host.clone(),
                socket_path: listener
                    .unix_socket_path
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
                tls: protocol.is_some() && bound.options.live.borrow().acceptor.is_some(),
            });
        }
        ControlInventory::new(listeners, &config.plugin_inventory)
    }

    pub async fn run<H, F, R, RF, E>(self, handler: H, reload: R) -> Result<(), ServerError>
    where
        H: Fn(Connection) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
        R: Fn() -> RF,
        RF: Future<Output = Result<(), E>>,
        E: Display,
    {
        self.run_with_signals(
            handler,
            async |certificates: &mut CertificateReloader| {
                certificates.refresh(None);
                reload().await
            },
            || {},
            async |_| {},
            || {},
        )
        .await
    }

    /// Installs signal handlers before calling `ready`. The reload callback
    /// refreshes certificates without rebinding sockets; `shutdown` asks the
    /// broker to close clients.
    pub async fn run_with_signals<H, F, E, S>(
        self,
        handler: H,
        reload: impl AsyncFn(&mut CertificateReloader) -> Result<(), E>,
        ready: impl FnOnce(),
        auxiliary: impl AsyncFn(BrokerSignal),
        shutdown: S,
    ) -> Result<(), ServerError>
    where
        H: Fn(Connection) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
        E: Display,
        S: FnOnce(),
    {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};

            let mut interrupt = signal(SignalKind::interrupt()).map_err(ServerError::Signal)?;
            let mut terminate = signal(SignalKind::terminate()).map_err(ServerError::Signal)?;
            let mut hangup = signal(SignalKind::hangup()).map_err(ServerError::Signal)?;
            let mut backup = signal(SignalKind::user_defined1()).map_err(ServerError::Signal)?;
            let mut diagnostics =
                signal(SignalKind::user_defined2()).map_err(ServerError::Signal)?;
            #[cfg(any(target_os = "android", target_os = "linux"))]
            let mut rotate =
                signal(SignalKind::from_raw(nix::libc::SIGRTMIN())).map_err(ServerError::Signal)?;
            let mut rotation = async || {
                #[cfg(any(target_os = "android", target_os = "linux"))]
                {
                    rotate.recv().await;
                }
                #[cfg(not(any(target_os = "android", target_os = "linux")))]
                pending::<()>().await;
            };
            let stop = async {
                tokio::select! {
                    _ = interrupt.recv() => (),
                    _ = terminate.recv() => (),
                }
            };
            // Mosquitto src/loop.c: mosquitto_main_loop calls watchdog__check
            // on every iteration, after main has sent READY=1.
            let mut watchdog = self.watchdog.map(|period| {
                let start = tokio::time::Instant::now() + Duration::from_secs(1);
                let mut ticks = tokio::time::interval_at(start, period);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticks
            });
            let signals = async || {
                // Mosquitto src/signals.c: signal__flag_check processes
                // these flags between iterations of the main loop.
                tokio::select! {
                    biased;
                    _ = backup.recv() => BrokerSignal::Backup,
                    () = rotation() => BrokerSignal::Rotate,
                    _ = hangup.recv() => BrokerSignal::Reload,
                    _ = diagnostics.recv() => BrokerSignal::Diagnostics,
                    _ = async {
                        match &mut watchdog {
                            Some(ticks) => ticks.tick().await,
                            None => pending().await,
                        }
                    } => BrokerSignal::Watchdog,
                }
            };
            ready();
            self.serve(handler, reload, signals, auxiliary, stop, shutdown)
                .await
        }
        #[cfg(not(unix))]
        {
            // There is no SIGHUP or SIGTERM on Windows.
            let _ = reload;
            let signal_error = std::cell::Cell::new(None);
            let stop = async {
                signal_error.set(tokio::signal::ctrl_c().await.err());
            };
            ready();
            self.serve(
                handler,
                async |_: &mut CertificateReloader| Ok::<_, E>(()),
                async || pending().await,
                auxiliary,
                stop,
                shutdown,
            )
            .await;
            signal_error
                .into_inner()
                .map_or(Ok(()), |error| Err(ServerError::Signal(error)))
        }
    }

    /// Runs the listeners until a caller-managed shutdown signal resolves.
    pub async fn run_until<H, F, U, S>(
        self,
        handler: H,
        stop: U,
        shutdown: S,
    ) -> Result<(), ServerError>
    where
        H: Fn(Connection) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
        U: Future<Output = ()>,
        S: FnOnce(),
    {
        self.serve(
            handler,
            async |_: &mut CertificateReloader| Ok::<_, io::Error>(()),
            async || pending().await,
            async |_| {},
            stop,
            shutdown,
        )
        .await
    }

    async fn serve<H, F, E, U, S>(
        self,
        handler: H,
        reload: impl AsyncFn(&mut CertificateReloader) -> Result<(), E>,
        mut signals: impl AsyncFnMut() -> BrokerSignal,
        auxiliary: impl AsyncFn(BrokerSignal),
        stop: U,
        shutdown: S,
    ) -> Result<(), ServerError>
    where
        H: Fn(Connection) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
        E: Display,
        U: Future<Output = ()>,
        S: FnOnce(),
    {
        if self.observed_broker.is_none()
            && self.listeners.iter().any(|listener| {
                let options = &listener.options;
                options.iot_websocket.is_some()
                    || options.iot_authorizer.is_some()
                    || options.iot_domain.is_some()
            })
        {
            return Err(ServerError::Arguments(
                "AWS IoT device listeners require the IoT broker.".into(),
            ));
        }
        let (cancel, _) = watch::channel(false);
        let mut serving = JoinSet::new();
        let handler = Arc::new(handler);
        let mut certificates = CertificateReloader {
            listeners: Vec::new(),
        };
        let (mqtt_fds, http_fds) = descriptor_budgets(&self.listeners);
        let limit = self.memory_high_watermark;
        let pressure = (limit != 0).then(|| {
            let pressure = Arc::new(match &self.observed_broker {
                Some(broker) => MemoryPressure::Broker(broker.clone()),
                None => MemoryPressure::Listener(AtomicBool::new(false)),
            });
            // Sample before accepting sockets. Subsequent samples must not
            // wait for a backup, reload or policy check on the control loop.
            pressure.update(limit);
            serving.spawn(pressure.clone().monitor(limit, cancel.subscribe()));
            pressure
        });
        for listener in self.listeners {
            let mqtt = listener.options.config.protocol != ListenerProtocol::HttpApi;
            certificates.listeners.push(CertificateWatch::new(
                listener.options.clone(),
                listener.certificate,
            ));
            for socket in listener.sockets {
                let worker = SocketWorker {
                    socket,
                    pressure: if mqtt { pressure.clone() } else { None },
                    options: listener.options.clone(),
                    global_limit: if mqtt {
                        self.global_limit.clone()
                    } else {
                        None
                    },
                    fd_budget: if mqtt {
                        mqtt_fds.clone()
                    } else {
                        http_fds.clone()
                    },
                    set_tcp_nodelay: self.set_tcp_nodelay,
                    connection_messages: mqtt && self.connection_messages,
                    observed_broker: if mqtt {
                        self.observed_broker.clone()
                    } else {
                        None
                    },
                };
                serving.spawn(worker.run(handler.clone(), cancel.subscribe()));
            }
        }

        // MQExtended deviation: Mosquitto src/signals.c: signal__flag_check
        // refreshes certificates and file policies only on SIGHUP.
        let period = Duration::from_secs(10);
        let refresh_tick = tokio::time::sleep(period);
        tokio::pin!(refresh_tick);

        tokio::pin!(stop);
        let result = loop {
            self.last_iteration.send_replace(Instant::now());
            tokio::select! {
                biased;
                () = &mut stop => break Ok(()),
                Some(result) = serving.join_next() => {
                    // Both accept workers and the RSS monitor run until cancellation.
                    let error = match result {
                        Err(error) => error.to_string(),
                        Ok(()) => "listener worker ended".into(),
                    };
                    break Err(ServerError::ListenerTask(error));
                }
                event = signals() => {
                    if !matches!(event, BrokerSignal::Reload) {
                        auxiliary(event).await;
                        continue;
                    }
                    // Mosquitto src/signals.c: signal__flag_check; configuration reload
                    // refreshes certificates without rebinding any listening socket.
                    tracing::info!("Reloading config.");
                    if let Err(error) = reload(&mut certificates).await {
                        // Mosquitto src/signals.c: signal__flag_check stops on security init failure.
                        break Err(ServerError::SecurityReload(error.to_string()));
                    }
                }
                () = &mut refresh_tick => {
                    certificates.refresh_changed();
                    auxiliary(BrokerSignal::PolicyCheck).await;
                    // Keep a full interval between policy observations even
                    // when a scheduled check is delayed by another reload.
                    refresh_tick.as_mut().reset(Instant::now() + period);
                }
            }
        };

        cancel.send_replace(true);
        shutdown();
        if tokio::time::timeout(Duration::from_secs(5), async {
            while serving.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            serving.shutdown().await;
        }
        result
    }
}

fn resident_bytes() -> io::Result<u64> {
    fs::read_to_string("/proc/self/status")?
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rss| rss.split_ascii_whitespace().next())
        .and_then(|kb| kb.parse::<u64>().ok())
        .and_then(|kb| kb.checked_mul(1024))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing VmRSS"))
}

// With a broker, use the very same flag for accept, CONNECT, packets and readiness.
enum MemoryPressure {
    Broker(mqx_broker::Broker),
    Listener(AtomicBool),
}

impl MemoryPressure {
    fn high(&self) -> bool {
        match self {
            Self::Broker(broker) => broker.memory_pressure(),
            Self::Listener(high) => high.load(Ordering::Relaxed),
        }
    }

    fn update(&self, limit: u64) {
        let was_high = self.high();
        let threshold = if was_high { limit - limit / 10 } else { limit };
        let high = match resident_bytes() {
            Ok(bytes) => bytes >= threshold,
            Err(error) => {
                if !was_high {
                    tracing::error!("Cannot measure memory usage: {error}");
                }
                true
            }
        };
        if high != was_high {
            match self {
                Self::Broker(broker) => broker.set_memory_pressure(high),
                Self::Listener(flag) => flag.store(high, Ordering::Relaxed),
            }
            tracing::warn!(high, limit, "MQTT memory pressure changed");
        }
    }

    async fn monitor(self: Arc<Self>, limit: u64, mut cancel: watch::Receiver<bool>) {
        let period = Duration::from_millis(100);
        let mut ticks = tokio::time::interval_at(Instant::now() + period, period);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = cancel.changed() => return,
                _ = ticks.tick() => self.update(limit),
            }
        }
    }
}

struct SocketWorker {
    socket: ListeningSocket,
    pressure: Option<Arc<MemoryPressure>>,
    options: Arc<ListenerOptions>,
    global_limit: Option<Arc<Semaphore>>,
    fd_budget: Option<Arc<Semaphore>>,
    set_tcp_nodelay: bool,
    connection_messages: bool,
    observed_broker: Option<mqx_broker::Broker>,
}

impl SocketWorker {
    async fn run<H, F>(self, handler: Arc<H>, mut cancel: watch::Receiver<bool>)
    where
        H: Fn(Connection) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let mut connections = JoinSet::new();
        let mut retry = AcceptBackoff::default();
        let Self {
            socket,
            options,
            global_limit,
            pressure,
            set_tcp_nodelay,
            fd_budget,
            connection_messages,
            observed_broker,
        } = self;
        loop {
            tokio::select! {
                biased;
                _ = cancel.changed() => break,
                Some(result) = connections.join_next() => {
                    if let Err(error) = result {
                        tracing::error!("Connection task failed: {error}");
                    }
                }
                accepted = socket.accept(fd_budget.as_ref(), retry.0.map(|(at, _)| at)) => {
                    let (stream, peer_addr, fd) = match accepted {
                        Ok(pair) => {
                            retry.0 = None;
                            pair
                        }
                        Err(error) => {
                            if retry.failed() {
                                tracing::warn!("Listener accept failed: {error}");
                            }
                            continue;
                        }
                    };
                    if let Some(broker) = &observed_broker {
                        broker.record_socket_accept();
                    }
                    if pressure.as_ref().is_some_and(|pressure| pressure.high()) {
                        continue;
                    }
                    let accepted_at = Instant::now();
                    // Mosquitto src/net.c: net__socket_accept checks both caps before starting TLS.
                    let (Ok(local), Ok(global)) = (
                        options.limit.clone().map(Semaphore::try_acquire_owned).transpose(),
                        global_limit.clone().map(Semaphore::try_acquire_owned).transpose(),
                    ) else {
                        if observed_broker.as_ref().map_or(connection_messages, mqx_broker::Broker::connection_messages) {
                            match peer_addr {
                                Some(peer_addr) => tracing::info!(target: "mqx::notice", "Client connection from {} denied: max_connections exceeded.", mqx_broker::inet_ntop(peer_addr.ip())),
                                None => {
                                    if let Some(path) = &options.config.unix_socket_path {
                                        tracing::info!(target: "mqx::notice", "Client connection from {} denied: max_connections exceeded.", path.display());
                                    }
                                }
                            }
                        }
                        continue;
                    };
                    // src/net.c: net__socket_accept only sets TCP_NODELAY on TCP listeners.
                    if set_tcp_nodelay && let Err(error) = stream.set_tcp_nodelay() {
                        tracing::warn!("Unable to set TCP_NODELAY: {error}");
                    }
                    #[cfg(not(any(target_os = "android", target_os = "linux")))]
                    if let SocketStream::Tcp(socket) = &stream
                        && let Err(error) = set_tcp_keepalive(&SockRef::from(socket))
                    {
                        tracing::debug!("Unable to configure TCP keepalive: {error}");
                    }
                    let handler = handler.clone();
                    let options = options.clone();
                    let mut cancel = cancel.clone();
                    let observation = observed_broker.as_ref().map(mqx_broker::Broker::track_socket);
                    let iot_broker = if options.iot_websocket.is_some()
                        || options.iot_domain.is_some()
                        || options.iot_jitr.is_some()
                    {
                        observed_broker.clone()
                    } else {
                        None
                    };
                    connections.spawn(async move {
                        let _permits = (local, global, fd);
                        let connection_messages = || observation.as_ref().map_or(
                            connection_messages,
                            mqx_broker::SocketObservation::connection_messages,
                        );
                        let LiveTls { acceptor, tls, proxy } = options.live.borrow().clone();
                        let mut peer = match peer_addr {
                            Some(address) => PeerAddress::Ip(address, None),
                            None => PeerAddress::LocalUnix(
                                options.config.unix_socket_path.as_deref()
                                    .expect("Unix listener has a socket path"),
                            ),
                        };
                        let listener = &options.config;
                        let iot_socket = match (&stream, peer_addr) {
                            (SocketStream::Tcp(stream), Some(source_addr))
                                if proxy.is_none()
                                    && (tls.aws_iot_certificate || options.iot_websocket.is_some()) =>
                            {
                                Some(mqx_broker::IotSocketInfo {
                                    source_addr,
                                    target_addr: stream.local_addr().ok(),
                                })
                            }
                            _ => None,
                        };
                        // Mosquitto src/net.c: net__socket_accept logs direct
                        // transport sockets before negotiation, not PROXY sockets.
                        if connection_messages() && proxy.is_none() {
                            tracing::info!(target: "mqx::notice", "New connection from {peer} on port {}.", listener.port);
                        }
                        let (stream, cert_identity, tls_session) = if options.iot_websocket.is_some()
                            || options.iot_authorizer.is_some()
                            || options.iot_domain.is_some()
                            || proxy.is_some() || acceptor.is_some() || options.websockets.is_some()
                        {
                            let budget = if options.iot_authorizer.is_some() {
                                iot_authorizer::HANDSHAKE_TIMEOUT
                            } else if options.iot_websocket.is_some() {
                                iot_websocket::HANDSHAKE_TIMEOUT
                            } else if options.iot_domain.is_some() {
                                iot_domains::HANDSHAKE_TIMEOUT
                            } else {
                                PROXY_HEADER_TIMEOUT
                            };
                            let negotiation = async {
                                let reserved = options.reserved_domains.as_deref().unwrap_or_default();
                                let jitr = options.iot_jitr.as_ref();
                                if jitr.is_some()
                                    && (proxy.is_some()
                                        || options.websockets.is_some()
                                        || options.iot_authorizer.is_some()
                                        || !matches!(listener.protocol, ListenerProtocol::Mqtt))
                                {
                                    return Err(transport::NegotiationError::IotJitrUnavailable);
                                }
                                if let Some(domain) = &options.iot_domain {
                                    let (
                                        SocketStream::Tcp(stream),
                                        Some(ListenerAcceptor::Rustls(acceptor)),
                                        Some(broker),
                                    ) = (stream, acceptor, iot_broker.as_ref()) else {
                                        return Err(transport::NegotiationError::IotDomainUnavailable);
                                    };
                                    use mqx_iot::domains::Protocol;
                                    return match (domain.protocol, options.websockets.as_ref(), options.iot_websocket.as_ref()) {
                                        (Protocol::SecureMqtt, None, None) => transport::negotiate_iot_mqtt(
                                            stream, acceptor, &tls, transport::IotSni::Bound(domain), broker, jitr,
                                        ).await.map(Some),
                                        (Protocol::MqttWss, Some(ws), Some(auth)) => transport::negotiate_iot_websocket(
                                            stream, acceptor, ws, auth, broker, transport::IotSni::Bound(domain),
                                        ).await.map(Some),
                                        _ => Err(transport::NegotiationError::IotDomainUnavailable),
                                    };
                                }
                                if jitr.is_some() {
                                    let (
                                        SocketStream::Tcp(stream),
                                        Some(ListenerAcceptor::Rustls(acceptor)),
                                        Some(broker),
                                    ) = (stream, acceptor, iot_broker.as_ref()) else {
                                        return Err(transport::NegotiationError::IotJitrUnavailable);
                                    };
                                    return transport::negotiate_iot_mqtt(
                                        stream, acceptor, &tls, transport::IotSni::Unbound(reserved), broker, jitr,
                                    ).await.map(Some);
                                }
                                if let Some(auth) = &options.iot_authorizer {
                                    let (SocketStream::Tcp(stream), Some(ListenerAcceptor::Rustls(acceptor))) = (stream, acceptor) else {
                                        return Err(transport::NegotiationError::IotAuthorizerUnavailable);
                                    };
                                    return auth.negotiate(stream, acceptor, options.websockets.as_ref()).await.map(Some);
                                }
                                if let Some(auth) = &options.iot_websocket {
                                    let (
                                        SocketStream::Tcp(stream),
                                        Some(ListenerAcceptor::Rustls(acceptor)),
                                        Some(ws),
                                        Some(broker),
                                    ) = (stream, acceptor, options.websockets.as_ref(), iot_broker.as_ref())
                                    else {
                                        return Err(transport::NegotiationError::IotWebsocketUnavailable);
                                    };
                                    return transport::negotiate_iot_websocket(
                                        stream, acceptor, ws, auth, broker, transport::IotSni::Unbound(reserved),
                                    ).await.map(Some);
                                }
                                transport::negotiate(
                                    stream, &mut peer, proxy, transport::Layers {
                                        acceptor,
                                        tls: &tls,
                                        ws: options.websockets.as_ref(),
                                        reserved,
                                    },
                                ).await
                            };
                            // Mosquitto src/context.c: context__init and src/keepalive.c:
                            // keepalive__check. Layer upgrades share one pre-CONNECT budget.
                            let negotiated = tokio::select! {
                                biased;
                                _ = cancel.changed() => return,
                                // Release the TLS/WS handshake state once negotiated.
                                result = timeout_at(accepted_at + budget, Box::pin(negotiation)) => result,
                            };
                            match negotiated {
                                Ok(Ok(Some(transport))) => transport,
                                Ok(Ok(None)) => return,
                                Ok(Err(error)) => {
                                    if connection_messages() {
                                        tracing::debug!("Connection from {peer} ended: {error}");
                                    }
                                    return;
                                }
                                Err(_) => {
                                    if connection_messages() {
                                        tracing::debug!("Handshake from {peer} exceeded the initial keepalive");
                                    }
                                    return;
                                }
                            }
                        } else {
                            (ConnectionStream::plain(stream), transport::plain_identity(&tls), None)
                        };
                        let cert_identity = match (cert_identity, &options.iot_provisioning) {
                            (CertIdentity::IotCertificate { der, has_sni }, Some(provisioning)) => {
                                CertIdentity::IotFleetCertificate { der, has_sni, provisioning: provisioning.clone() }
                            }
                            (identity, _) => identity,
                        };
                        handler(Connection {
                            stream,
                            listener: listener.clone(),
                            listener_index: options.index,
                            peer_addr: peer.ip(),
                            accepted_at,
                            cert_identity,
                            peer_text: peer.text(),
                            tls: tls_session,
                            iot_socket,
                        }).await;
                    });
                }
            }
        }
        drop(socket);
        while connections.join_next().await.is_some() {}
    }
}

fn set_tcp_keepalive(socket: &Socket) -> io::Result<()> {
    // MQTT keepalive 0 disables the MQTT timer, not dead transport detection.
    let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(300));
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "windows",
    ))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(30))
        .with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

fn descriptor_budgets(
    listeners: &[BoundListener],
) -> (Option<Arc<Semaphore>>, Option<Arc<Semaphore>>) {
    #[cfg(unix)]
    {
        use nix::sys::resource::{RLIM_INFINITY, Resource::RLIMIT_NOFILE, getrlimit};

        if let Ok((soft, _)) = getrlimit(RLIMIT_NOFILE)
            && soft != RLIM_INFINITY
        {
            // Count startup descriptors (including storage and listener
            // sockets) once, not on every accept. Allow runtime slack for
            // peer sockets, bridges, log rotation, and snapshot/WAL files.
            let open = fs::read_dir("/proc/self/fd").map_or_else(
                |_| 3 + listeners.iter().map(|l| l.sockets.len()).sum::<usize>(),
                |entries| entries.count().saturating_sub(1),
            );
            let available = usize::try_from(soft)
                .unwrap_or(usize::MAX)
                .saturating_sub(open);
            let has_http = listeners
                .iter()
                .any(|l| l.options.config.protocol == ListenerProtocol::HttpApi);
            let (mqtt, http) = split_descriptor_budget(available, has_http);
            let budget =
                |count: usize| Some(Arc::new(Semaphore::new(count.min(Semaphore::MAX_PERMITS))));
            return (budget(mqtt), budget(http));
        }
    }
    #[cfg(not(unix))]
    let _ = listeners;
    (None, None)
}

#[cfg(unix)]
fn split_descriptor_budget(available: usize, has_http: bool) -> (usize, usize) {
    let reserve = (available / 2).min(4096);
    // Leave slots for MQTT, HTTP and a static file even when dividing the
    // reserve would otherwise round the HTTP budget down to zero.
    let http = if has_http && available >= 3 {
        (reserve / 4).clamp(1, 64)
    } else {
        0
    };
    (available.saturating_sub(reserve + http), http)
}

async fn listener_addresses(
    listener: &ListenerConfig,
    local_only: bool,
) -> Result<Vec<SocketAddr>, ServerError> {
    let port = listener.port;
    let endpoint = listener
        .host
        .as_deref()
        .map_or_else(|| format!("port {port}"), |host| format!("{host}:{port}"));
    let bind_error = |source| ServerError::Bind {
        endpoint: endpoint.clone(),
        source,
    };
    if listener.protocol == ListenerProtocol::HttpApi {
        // http_api.c: http_api__start takes getaddrinfo's first TCP address
        // for an explicit host and opens one dual-stack socket otherwise.
        let address = if let Some(host) = &listener.host {
            lookup_host((host.as_str(), port))
                .await
                .map_err(bind_error)?
                .next()
                .ok_or_else(|| bind_error(io::ErrorKind::AddrNotAvailable.into()))?
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
        };
        return Ok(vec![address]);
    }
    let mut addresses = if let Some(host) = &listener.host {
        lookup_host((host.as_str(), port))
            .await
            .map_err(bind_error)?
            .collect::<Vec<_>>()
    } else {
        let (ip4, ip6) = if local_only {
            (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST)
        } else {
            (Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED)
        };
        vec![SocketAddr::from((ip4, port)), SocketAddr::from((ip6, port))]
    };
    addresses.retain(|address| match listener.socket_domain {
        SocketDomain::Any => true,
        SocketDomain::Ipv4 => address.is_ipv4(),
        SocketDomain::Ipv6 => address.is_ipv6(),
    });
    if let Some(interface) = &listener.bind_interface {
        addresses = interface_addresses(addresses, interface, listener.host.is_some())
            .map_err(bind_error)?;
    }
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty() {
        return Err(bind_error(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address matching socket_domain/bind_interface",
        )));
    }
    Ok(addresses)
}

#[cfg(unix)]
fn interface_addresses(
    addresses: Vec<SocketAddr>,
    interface: &str,
    explicit_host: bool,
) -> io::Result<Vec<SocketAddr>> {
    // Mosquitto src/net.c: net__bind_interface binds the interface address, not SO_BINDTODEVICE.
    let mut found = false;
    let mut interface_addrs = Vec::new();
    for entry in nix::ifaddrs::getifaddrs()? {
        if !entry.interface_name.eq_ignore_ascii_case(interface) {
            continue;
        }
        found = true;
        if let Some(address) = entry.address {
            if let Some(v4) = address.as_sockaddr_in() {
                interface_addrs.push(SocketAddr::from(*v4));
            } else if let Some(v6) = address.as_sockaddr_in6() {
                interface_addrs.push(SocketAddr::from(*v6));
            }
        }
    }
    if !found {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Interface {interface} does not exist."),
        ));
    }
    let mut bound = Vec::new();
    for address in addresses {
        if let Some(mut entry) = interface_addrs
            .iter()
            .copied()
            .find(|entry| entry.is_ipv4() == address.is_ipv4())
        {
            if explicit_host && entry.ip() != address.ip() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Interface address for {interface} does not match specified listener address ({address})."
                    ),
                ));
            }
            entry.set_port(address.port());
            bound.push(entry);
        }
    }
    Ok(bound)
}

#[cfg(not(unix))]
fn interface_addresses(_: Vec<SocketAddr>, _: &str, _: bool) -> io::Result<Vec<SocketAddr>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bind_interface is unsupported on this platform",
    ))
}

fn bind_socket(address: SocketAddr, dual_stack: bool) -> io::Result<TcpListeningSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    // Linux inherits these options on accept. Set them once per listener
    // rather than adding four socket syscalls on every new connection.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    if let Err(error) = set_tcp_keepalive(&socket) {
        tracing::debug!("Unable to configure TCP keepalive: {error}");
    }
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(!dual_stack)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(100)?;
    #[cfg(unix)]
    let listener = register_accept(socket);
    #[cfg(not(unix))]
    let listener = TcpListener::from_std(socket.into());
    listener
}

#[cfg(unix)]
fn bind_unix_socket(path: &Path) -> io::Result<ListeningSocket> {
    use nix::sys::stat::{Mode, umask};
    use socket2::SockAddr;

    // Mosquitto src/net.c: net__socket_listen_unix replaces stale sockets
    // and listens with backlog 10. Never unlink a file or a serving listener.
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in Unix socket path",
        ));
    }
    let address = SockAddr::unix(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Path to unix socket is too long \"{}\".", path.display()),
        )
    })?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "Unix listener path exists and is not a socket",
                ));
            }
            let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&address) {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    unlink_same_socket(path, metadata.dev(), metadata.ino())?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(()) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) => return Err(error),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    tracing::info!("Opening unix listen socket on path {}.", path.display());
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    {
        // Mosquitto creates the socket under umask 0007, not chmod after bind.
        // Serialize this process-global change with other Unix listener binds.
        static BIND_UMASK: Mutex<()> = Mutex::new(());
        let _guard = BIND_UMASK.lock().expect("Unix listener bind lock poisoned");
        let old_mask = umask(Mode::S_IRWXO);
        let result = socket.bind(&address);
        umask(old_mask);
        result?;
    }
    let metadata = fs::symlink_metadata(path)?;
    let path = UnixSocketPath {
        path: path.to_owned(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    socket.listen(10)?;
    socket.set_nonblocking(true)?;
    let socket = register_accept(socket)?;
    Ok(ListeningSocket::Unix {
        _path: path,
        socket,
    })
}

#[cfg(not(unix))]
fn bind_unix_socket(_: &Path) -> io::Result<ListeningSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Unix socket listeners are unsupported on this platform",
    ))
}

#[cfg(unix)]
struct UnixSocketPath {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn unlink_same_socket(path: &Path, dev: u64, ino: u64) -> io::Result<()> {
    let current = fs::symlink_metadata(path)?;
    if current.file_type().is_socket() && (current.dev(), current.ino()) == (dev, ino) {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(unix)]
impl Drop for UnixSocketPath {
    fn drop(&mut self) {
        // A replacement listener may already be serving at our former pathname.
        let _ = unlink_same_socket(&self.path, self.dev, self.ino);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, pin::pin, task::Poll};
    use tokio::{io::duplex, net::TcpStream};

    #[tokio::test(start_paused = true)]
    async fn failed_accept_backs_off_until_a_successful_socket() {
        let listener = bind_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let address = tcp_listener_address(&listener).unwrap();
        let listener = ListeningSocket::Tcp(listener);
        let _client = TcpStream::connect(address).await.unwrap();
        let mut retry = AcceptBackoff::default();
        assert!(retry.failed());
        for _ in 0..10 {
            assert!(!retry.failed(), "warn only once during a streak");
        }
        let started = Instant::now();
        listener
            .accept(None, retry.0.map(|(at, _)| at))
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        retry.0 = None;
        assert!(retry.failed(), "a new error streak must warn again");
        let _client = TcpStream::connect(address).await.unwrap();
        let started = Instant::now();
        listener
            .accept(None, retry.0.map(|(at, _)| at))
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_millis(100));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn client_descriptor_budget_waits_before_accept_and_recovers() {
        let listener = bind_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let address = tcp_listener_address(&listener).unwrap();
        let listener = ListeningSocket::Tcp(listener);
        let budget = Arc::new(Semaphore::new(1));
        let _first = TcpStream::connect(address).await.unwrap();
        let first = listener.accept(Some(&budget), None).await.unwrap();
        let second = TcpStream::connect(address).await.unwrap();
        let mut serving = pin!(listener.accept(Some(&budget), None));
        assert!(poll_fn(|cx| Poll::Ready(serving.as_mut().poll(cx).is_pending())).await);
        drop(first);
        assert_eq!(serving.await.unwrap().1, Some(second.local_addr().unwrap()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn idle_listener_does_not_reserve_another_listeners_descriptor() {
        let idle =
            ListeningSocket::Tcp(bind_socket("127.0.0.1:0".parse().unwrap(), false).unwrap());
        let busy = bind_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let address = tcp_listener_address(&busy).unwrap();
        let busy = ListeningSocket::Tcp(busy);
        let budget = Arc::new(Semaphore::new(1));
        let mut waiting = pin!(idle.accept(Some(&budget), None));
        assert!(poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx).is_pending())).await);
        assert_eq!(budget.available_permits(), 1);
        let active = TcpStream::connect(address).await.unwrap();
        let accepted = busy.accept(Some(&budget), None).await.unwrap();
        assert_eq!(accepted.1, Some(active.local_addr().unwrap()));
        assert_eq!(budget.available_permits(), 0);
        drop(accepted);
        assert_eq!(budget.available_permits(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_budget_keeps_http_available_with_three_free_descriptors() {
        assert_eq!(split_descriptor_budget(3, true), (1, 1));
        assert_eq!(split_descriptor_budget(3, false), (2, 0));
    }

    #[cfg(unix)]
    #[test]
    fn capath_fingerprints_track_hashed_entries_and_replaced_link_targets() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let capath = dir.path().join("capath");
        let target = dir.path().join("authority");
        fs::create_dir(&capath).unwrap();
        fs::write(&target, b"old").unwrap();
        symlink(&target, capath.join("cafebeef.0")).unwrap();
        fs::write(capath.join("cafebeef.1"), b"certificate").unwrap();
        fs::write(capath.join("cafebeef.01"), b"not an indexed certificate").unwrap();
        let tls = crate::TlsConfig {
            capath: Some(capath),
            ..Default::default()
        };
        let before = certificate_fingerprint(&tls);
        assert_eq!(before.ca_entries.len(), 2);
        assert!(before.ca_entries[&(0xcafe_beef, 0)].is_some());
        assert!(before.ca_entries[&(0xcafe_beef, 1)].is_some());
        assert!(before == certificate_fingerprint(&tls));

        // Same byte count, but a new inode outside the watched directory.
        let replacement = dir.path().join("replacement");
        fs::write(&replacement, b"new").unwrap();
        fs::rename(replacement, target).unwrap();
        let after = certificate_fingerprint(&tls);
        assert!(before.files == after.files);
        assert!(before.ca_entries[&(0xcafe_beef, 1)] == after.ca_entries[&(0xcafe_beef, 1)]);
        assert!(before.ca_entries[&(0xcafe_beef, 0)] != after.ca_entries[&(0xcafe_beef, 0)]);
    }

    #[tokio::test]
    async fn https_keeps_the_old_certificate_until_the_requested_files_arrive() {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
        use rcgen::{CertifiedKey, generate_simple_self_signed};
        use tokio_openssl::SslStream;

        async fn peer_certificate(listener: &ListenerOptions) -> Vec<u8> {
            let acceptor = listener.live.borrow().acceptor.clone().unwrap();
            let ListenerAcceptor::Rustls(acceptor) = acceptor else {
                unreachable!("HTTPS uses the rustls acceptor");
            };
            let (client, server) = duplex(32_768);
            let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
            // The test compares the exact peer certificate rather than relying on wall time.
            connector.set_verify(SslVerifyMode::NONE);
            let ssl = connector
                .build()
                .configure()
                .unwrap()
                .into_ssl("localhost")
                .unwrap();
            let mut client = SslStream::new(ssl, client).unwrap();
            let (client_result, server_result) = tokio::join!(
                std::pin::Pin::new(&mut client).connect(),
                acceptor.accept(server)
            );
            client_result.unwrap();
            server_result.unwrap();
            client.ssl().peer_certificate().unwrap().to_der().unwrap()
        }

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("old.pem");
        let key_path = dir.path().join("old.key");
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        fs::write(&cert_path, cert.pem()).unwrap();
        fs::write(&key_path, signing_key.serialize_pem()).unwrap();
        let mut config = ServerConfig::parse(
            r#"{"listeners":[{"port":1883,"host":"127.0.0.1"},{"port":9883,"host":"127.0.0.1","protocol":"http_api"}]}"#,
        )
        .unwrap();
        for listener in &mut config.listeners {
            listener.port = 0;
        }
        config.listeners[1].tls.certfile = Some(cert_path);
        config.listeners[1].tls.keyfile = Some(key_path);
        let mut server = Server::bind(&config).await.unwrap();
        let bound = server.listeners.pop().unwrap();
        let mut reload = CertificateReloader {
            listeners: vec![CertificateWatch::new(
                bound.options.clone(),
                bound.certificate,
            )],
        };
        assert_eq!(peer_certificate(&bound.options).await, cert.der().as_ref());

        let cert_path = dir.path().join("new.pem");
        let key_path = dir.path().join("new.key");
        config.listeners[1].tls.certfile = Some(cert_path.clone());
        config.listeners[1].tls.keyfile = Some(key_path.clone());
        #[cfg(unix)]
        nix::unistd::mkfifo(&cert_path, nix::sys::stat::Mode::S_IRUSR).unwrap();
        reload.refresh(Some(&config));
        assert_eq!(peer_certificate(&bound.options).await, cert.der().as_ref());
        #[cfg(unix)]
        fs::remove_file(&cert_path).unwrap();
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        fs::write(cert_path, cert.pem()).unwrap();
        fs::write(key_path, signing_key.serialize_pem()).unwrap();
        reload.refresh_changed();
        assert_eq!(peer_certificate(&bound.options).await, cert.der().as_ref());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn rss_monitor_recovers_admission_while_backup_is_blocked() {
        let mut config = ServerConfig::parse(
            r#"{"listeners":[{"port":1883,"host":"127.0.0.1"}],"memory_high_watermark":1099511627776}"#,
        )
        .unwrap();
        config.listeners[0].port = 0;
        let broker = mqx_broker::Broker::new(mqx_broker::BrokerConfig::default());
        let server = Server::bind(&config)
            .await
            .unwrap()
            .with_broker_observation(broker.clone());
        let entered = Arc::new(tokio::sync::Notify::new());
        let backup = entered.clone();
        let serving = tokio::spawn(server.serve(
            |_| async {},
            async |_: &mut CertificateReloader| Ok::<_, io::Error>(()),
            async || BrokerSignal::Backup,
            async move |_| {
                backup.notify_one();
                pending::<()>().await;
            },
            pending(),
            || {},
        ));
        entered.notified().await;
        // Simulate a previous high sample. Actual RSS is now well below 1 TiB.
        broker.set_memory_pressure(true);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!broker.memory_pressure());
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn http_liveness_fails_when_the_control_loop_stops() {
        use mqx_broker::{Broker, BrokerConfig, SecurityHandle};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            sync::Notify,
        };

        async fn probe(address: SocketAddr) -> String {
            let mut http = TcpStream::connect(address).await.unwrap();
            http.write_all(
                b"GET /api/v1/mqx/live HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut response = String::new();
            http.read_to_string(&mut response).await.unwrap();
            response
        }

        let mut config = ServerConfig::parse(
            r#"{"allow_anonymous":true,"listeners":[{"port":1883,"host":"127.0.0.1"},{"port":9883,"host":"127.0.0.1","protocol":"http_api"}]}"#,
        )
        .unwrap();
        for listener in &mut config.listeners {
            listener.port = 0;
        }
        let server = Server::bind(&config).await.unwrap();
        let address = server.local_addrs().last().unwrap().unwrap();
        let broker = Broker::new(BrokerConfig::default());
        let http = Arc::new(crate::HttpApi::new(&config, &server));
        let entered = Arc::new(Notify::new());
        let stall = entered.clone();
        let serving = tokio::spawn(server.serve(
            move |connection| {
                let http = http.clone();
                let broker = broker.clone();
                async move {
                    http.serve(connection, &broker, &SecurityHandle::default(), &|| true)
                        .await
                        .unwrap();
                }
            },
            async |_: &mut CertificateReloader| Ok::<_, io::Error>(()),
            async || pending().await,
            async move |_| {
                stall.notify_one();
                pending::<()>().await;
            },
            pending(),
            || {},
        ));
        assert!(probe(address).await.starts_with("HTTP/1.1 200 "));
        entered.notified().await;
        tokio::time::advance(Duration::from_secs(121)).await;
        assert!(probe(address).await.starts_with("HTTP/1.1 503 "));
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
    }
}
