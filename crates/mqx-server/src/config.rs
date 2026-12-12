mod bridge;
mod json;
mod plugin;
#[cfg(test)]
mod tests;

pub use plugin::FilePlugins;

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use mqx_bridge::BridgeConfig;
use mqx_cluster::{ClusterConfig, ClusterSecurity, MAX_SNAPSHOT_SIZE, MAX_STORAGE_RESERVE};

use json::{Json, Object, Unique, Value, exclusive, member, required};

use crate::{ServerError, kubernetes::valid_dns_label};

const DEFAULT_PORT: u16 = 1883;
pub(crate) const CMD_PORT_LIMIT: usize = 10;
const MAX_JSON_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listeners: Vec<ListenerConfig>,
    pub bridges: Vec<BridgeConfig>,
    pub local_only: bool,
    pub per_listener_settings: bool,
    pub set_tcp_nodelay: bool,
    pub security: SecurityConfig,
    /// The active plugin, even when it is not attached to a listener.
    pub dynamic_security: Option<DynamicSecurityConfig>,
    pub sparkplug_aware: bool,
    /// Explicit plugins in initialization order.
    pub plugin_inventory: Vec<&'static str>,
    #[cfg(feature = "external-auth")]
    /// Natively implemented third-party auth plugins in declaration order.
    /// A listener refers to one by its index.
    pub external_plugins: Vec<ExternalPluginConfig>,
    pub limits: BrokerLimits,
    pub log: LogConfig,
    pub user: String,
    pub pid_file: Option<PathBuf>,
    pub sys_interval: u16,
    pub enable_control_api: bool,
    pub persistence: PersistenceConfig,
    pub storage_kms: Option<crate::storage_kms::Config>,
    pub aws_iot_config: Option<PathBuf>,
    pub cluster: Option<ClusterConfig>,
    pub shared_database: Option<mqx_broker::SharedDatabaseConfig>,
    pub cluster_kubernetes_rollout: Option<BTreeMap<u64, String>>,
    pub auto_recover: bool,
    pub auto_recover_timeout: Option<Duration>,
    /// Parse-time operator notices, emitted after the logging destinations are configured.
    pub notices: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DynamicSecurityConfig {
    pub config_file: PathBuf,
    pub password_init_file: Option<PathBuf>,
    /// Whether the plugin's callbacks run before the built-in file callbacks.
    pub before_file: bool,
}

#[cfg(feature = "external-auth")]
/// A built-in auth plugin selected by its library filename, and its options.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalPluginConfig {
    pub path: String,
    pub library: mqx_extauth::Library,
    /// `auth_opt_*`/`plugin_opt_*` with the prefix removed, in order.
    pub options: Vec<(String, String)>,
    /// `auth_plugin_deny_special_chars`.
    pub deny_special_chars: bool,
}

#[derive(Clone, Debug)]
pub struct PersistenceConfig {
    pub enabled: bool,
    pub file: Option<PathBuf>,
    pub location: Option<PathBuf>,
    pub autosave_interval: u32,
    pub autosave_on_changes: bool,
}

impl Default for PersistenceConfig {
    // Mosquitto src/conf.c: config__init_reload and config__check.
    fn default() -> Self {
        Self {
            enabled: false,
            file: None,
            location: None,
            autosave_interval: 1800,
            autosave_on_changes: false,
        }
    }
}

impl PersistenceConfig {
    pub fn mosquitto_path(&self) -> PathBuf {
        let file = self
            .file
            .as_deref()
            .unwrap_or_else(|| Path::new("mosquitto.db"));
        let Some(location) = self.location.as_ref().filter(|p| !p.as_os_str().is_empty()) else {
            return file.into();
        };
        // config__check concatenates even if persistence_file begins with '/'.
        let mut path = location.as_os_str().to_owned();
        path.push(std::path::MAIN_SEPARATOR_STR);
        path.push(file.as_os_str());
        path.into()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerLimits {
    pub global_max_clients: usize,
    pub global_max_connections: usize,
    /// Linux process RSS threshold in bytes. Zero disables load shedding.
    pub memory_high_watermark: u64,
    pub max_inflight_messages: u16,
    pub max_inflight_bytes: usize,
    pub max_queued_messages: usize,
    pub max_queued_bytes: usize,
    pub max_keepalive: u16,
    pub max_packet_size: usize,
    pub message_size_limit: usize,
    pub persistent_client_expiration: Option<Duration>,
    pub retain_expiry_interval: Option<Duration>,
    pub retain_max_age: Option<Duration>,
    pub queue_qos0_messages: bool,
    pub retain_available: bool,
    pub upgrade_outgoing_qos: bool,
    pub allow_duplicate_messages: bool,
    pub check_retain_source: bool,
    pub clientid_prefixes: Option<String>,
    pub packet_buffer_size: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerConfig {
    pub port: u16,
    pub host: Option<String>,
    pub unix_socket_path: Option<PathBuf>,
    pub socket_domain: SocketDomain,
    pub protocol: ListenerProtocol,
    /// Zero is unlimited, including the negative values accepted by Mosquitto.
    pub max_connections: usize,
    pub max_qos: u8,
    pub disable_protocol_v3: bool,
    pub disable_protocol_v4: bool,
    pub disable_protocol_v5: bool,
    pub max_topic_alias: u16,
    pub max_topic_alias_broker: u16,
    pub use_username_as_clientid: bool,
    pub mount_point: Option<String>,
    pub security: SecurityConfig,
    pub dynamic_security: Option<DynamicSecurityConfig>,
    /// Index into the configured external plugins, if enabled.
    pub external_plugin: Option<usize>,
    pub sparkplug_aware: bool,
    pub tls: TlsConfig,
    pub bind_interface: Option<String>,
    pub websockets_origins: Vec<String>,
    pub http_dir: Option<PathBuf>,
    /// Signed HTTPS authority expected on AWS IoT WebSocket upgrades.
    pub aws_iot_websocket: Option<String>,
    /// Public TLS authority of a dedicated AWS IoT custom authorizer listener.
    pub aws_iot_authorizer: Option<String>,
    /// Exact AWS IoT domain configuration assigned to this listener.
    pub aws_iot_domain: Option<crate::IotListenerDomain>,
    /// Trusts source addresses and (in v2) TLS authentication from the proxy.
    /// Restrict access to this listener to trusted proxy hosts.
    pub enable_proxy_protocol: Option<ProxyProtocol>,
    pub proxy_protocol_v2_require_tls: bool,
}

impl ListenerConfig {
    pub(crate) fn proxy_options(&self) -> Result<Option<mqx_proxy::ProxyOptions>, ServerError> {
        let Some(version) = self.enable_proxy_protocol else {
            return Ok(None);
        };
        let options = mqx_proxy::ProxyOptions {
            version,
            require_tls: self.proxy_protocol_v2_require_tls,
            require_certificate: self.tls.require_certificate,
            use_identity_as_username: self.tls.use_identity_as_username,
        };
        // Mosquitto src/conf.c: config__check_proxy. V2 gets its TLS policy
        // from the upstream proxy, not a second TLS session.
        options
            .validate_listener(
                self.tls.use_subject_as_username,
                self.tls.certfile.is_some(),
                self.tls.keyfile.is_some(),
            )
            .map_err(|error| {
                let message = match error {
                    mqx_proxy::ProxyError::SubjectUsernameWithV2 => {
                        "use_subject_as_username cannot be used with `enable_proxy_protocol 2`."
                    }
                    mqx_proxy::ProxyError::ListenerTlsWithV2 => {
                        "certfile and keyfile cannot be used with `enable_proxy_protocol 2`."
                    }
                    _ => return ServerError::Arguments(format!("Error: {error}")),
                };
                ServerError::Arguments(format!("Error: {message}"))
            })?;
        Ok(Some(options))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SocketDomain {
    #[default]
    Any,
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenerProtocol {
    Mqtt,
    Websockets,
    HttpApi,
}

pub use mqx_proxy::ProxyVersion as ProxyProtocol;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityConfig {
    /// `None` on a listener inherits the global policy unless per-listener settings are enabled.
    pub allow_anonymous: Option<bool>,
    pub allow_zero_length_clientid: bool,
    pub auto_id_prefix: Option<String>,
    pub password_file: Option<PathBuf>,
    pub acl_file: Option<PathBuf>,
    pub file_plugins: FilePlugins,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TlsConfig {
    pub cafile: Option<PathBuf>,
    pub capath: Option<PathBuf>,
    pub certfile: Option<PathBuf>,
    pub keyfile: Option<PathBuf>,
    pub require_certificate: bool,
    /// Use the verified client certificate as an AWS IoT device principal.
    pub aws_iot_certificate: bool,
    pub aws_iot_jitr: Option<IotJitr>,
    pub disable_client_cert_date_checks: bool,
    pub use_identity_as_username: bool,
    pub use_subject_as_username: bool,
    pub version: TlsVersion,
    pub ciphers: Option<String>,
    pub ciphers_tls13: Option<String>,
    pub crlfile: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IotJitr {
    pub sni: String,
    pub ca_certificate_id: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TlsVersion {
    #[default]
    Tls12OrNewer,
    Tls13,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogConfig {
    pub destinations: BTreeSet<LogDestination>,
    /// Rotate file logs at this size in bytes; zero leaves rotation to the operator.
    pub file_max_size: u64,
    pub types: BTreeSet<LogType>,
    /// Syslog facility number, before shifting it into the PRI field.
    pub facility: u8,
    pub connection_messages: bool,
    pub timestamp: bool,
    pub timestamp_format: Option<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LogDestination {
    Stderr,
    Stdout,
    File(PathBuf),
    Syslog,
    Topic,
    Dlt,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LogType {
    Error,
    Warning,
    Notice,
    Information,
    Debug,
    Subscribe,
    Unsubscribe,
    Internal,
    Websockets,
}

impl Default for BrokerLimits {
    // Mosquitto src/conf.c: config__init_reload.
    fn default() -> Self {
        Self {
            global_max_clients: 0,
            global_max_connections: 0,
            max_inflight_messages: 20,
            max_inflight_bytes: 0,
            max_queued_messages: 1000,
            // MQExtended bounds queued payload bytes by default.
            max_queued_bytes: 16 * 1024 * 1024,
            max_keepalive: 0,
            max_packet_size: 2_000_000,
            message_size_limit: 0,
            // MQExtended expires abandoned sessions and retained messages
            // even when these directives are not set.
            persistent_client_expiration: Some(Duration::from_secs(30 * 86400)),
            retain_expiry_interval: Some(Duration::from_secs(60 * 60)),
            retain_max_age: Some(Duration::from_secs(90 * 86400)),
            queue_qos0_messages: false,
            retain_available: true,
            upgrade_outgoing_qos: false,
            allow_duplicate_messages: true,
            check_retain_source: true,
            clientid_prefixes: None,
            packet_buffer_size: 4096,
            memory_high_watermark: 0,
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            allow_anonymous: None,
            allow_zero_length_clientid: true,
            auto_id_prefix: None,
            password_file: None,
            acl_file: None,
            file_plugins: FilePlugins::default(),
        }
    }
}

impl Default for ListenerConfig {
    // Mosquitto src/listeners.c: listener__set_defaults; src/conf.c: config__create_default_listener.
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            host: None,
            unix_socket_path: None,
            protocol: ListenerProtocol::Mqtt,
            socket_domain: SocketDomain::Any,
            max_connections: 0,
            max_qos: 2,
            disable_protocol_v3: false,
            disable_protocol_v4: false,
            disable_protocol_v5: false,
            max_topic_alias: 10,
            max_topic_alias_broker: 10,
            use_username_as_clientid: false,
            mount_point: None,
            security: SecurityConfig::default(),
            dynamic_security: None,
            external_plugin: None,
            sparkplug_aware: false,
            tls: TlsConfig::default(),
            bind_interface: None,
            websockets_origins: Vec::new(),
            http_dir: None,
            aws_iot_websocket: None,
            aws_iot_authorizer: None,
            aws_iot_domain: None,
            enable_proxy_protocol: None,
            proxy_protocol_v2_require_tls: false,
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            destinations: BTreeSet::from([LogDestination::Stderr, LogDestination::Dlt]),
            file_max_size: 64 * 1024 * 1024, // MQExtended deviation: bound file log growth.
            types: BTreeSet::from([
                LogType::Error,
                LogType::Warning,
                LogType::Notice,
                LogType::Information,
            ]),
            facility: 3, // LOG_DAEMON; conf.c: config__init_reload.
            connection_messages: true,
            timestamp: true,
            timestamp_format: None,
        }
    }
}

impl LogConfig {
    pub fn verbose(&mut self) {
        self.types = BTreeSet::from([
            LogType::Error,
            LogType::Warning,
            LogType::Notice,
            LogType::Information,
            LogType::Debug,
            LogType::Subscribe,
            LogType::Unsubscribe,
            LogType::Internal,
            LogType::Websockets,
        ]);
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Parser::default()
            .finish()
            .expect("default configuration is valid")
    }
}

impl ServerConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ServerError> {
        let path = path.as_ref();
        let mut parser = Parser::default();
        parser.read(&read_file(path, MAX_JSON_BYTES)?, path)?;
        parser.finish()
    }

    /// Validates the JSON and reads reloadable settings without reinitializing plugins.
    pub fn load_for_reload(path: impl AsRef<Path>) -> Result<Self, ServerError> {
        let mut parser = Parser {
            reloading: true,
            ..Parser::default()
        };
        let path = path.as_ref();
        parser.read(&read_file(path, MAX_JSON_BYTES)?, path)?;
        parser.finish()
    }

    /// Parses the main configuration; relative filenames resolve from the working directory.
    pub fn parse(input: &str) -> Result<Self, ServerError> {
        let mut parser = Parser::default();
        parser.read(input.as_bytes(), Path::new("<config>"))?;
        parser.finish()
    }

    /// In Mosquitto 2.1.4, repeated `-p` selects local-only ports and never overrides `listener`.
    /// See src/conf.c: config__parse_args; src/listeners.c: listeners__start_local_only.
    pub fn with_command_line_ports(mut self, ports: &[u16]) -> Self {
        if self.local_only && !ports.is_empty() {
            let dynamic_security = self
                .listeners
                .first()
                .and_then(|listener| listener.dynamic_security.as_ref());
            self.listeners = ports
                .iter()
                .copied()
                .map(|port| {
                    let mut listener = Self::local_listener(port);
                    listener.security.allow_anonymous = self.security.allow_anonymous;
                    listener.dynamic_security = dynamic_security.cloned();
                    listener.sparkplug_aware = self.sparkplug_aware;
                    listener
                })
                .collect();
        }
        self
    }

    /// Returns the source of the built-in file directives and zero-length client ID policy.
    pub fn security_for<'a>(&'a self, listener: &'a ListenerConfig) -> &'a SecurityConfig {
        if self.per_listener_settings {
            &listener.security
        } else {
            &self.security
        }
    }

    // Mosquitto src/plugin_basic_auth.c: mosquitto_basic_auth.
    pub fn allow_anonymous_for(&self, listener: &ListenerConfig) -> bool {
        listener.security.allow_anonymous.unwrap_or_else(|| {
            !self.per_listener_settings && self.security.allow_anonymous.unwrap_or(false)
        })
    }

    fn local_listener(port: u16) -> ListenerConfig {
        ListenerConfig {
            port,
            security: SecurityConfig {
                auto_id_prefix: Some("auto-".into()),
                ..SecurityConfig::default()
            },
            ..ListenerConfig::default()
        }
    }
}

struct Parser {
    config: ServerConfig,
    plugins: Vec<plugin::Plugin>,
    named_plugins: BTreeMap<Arc<str>, usize>,
    plugin_references: Vec<plugin::Reference>,
    listener_sources: Vec<(PathBuf, usize)>,
    bridge_sources: Vec<(PathBuf, usize)>,
    bridge_names: BTreeSet<String>,
    reloading: bool,
    log_dest_seen: bool,
    log_type_seen: bool,
    log_file_seen: bool,
    auto_recover_seen: bool,
    cluster: Option<(PathBuf, ClusterSection)>,
}

impl Default for Parser {
    fn default() -> Self {
        Self {
            config: ServerConfig {
                listeners: Vec::new(),
                bridges: Vec::new(),
                local_only: true,
                per_listener_settings: false,
                set_tcp_nodelay: false,
                security: SecurityConfig::default(),
                dynamic_security: None,
                sparkplug_aware: false,
                plugin_inventory: Vec::new(),
                #[cfg(feature = "external-auth")]
                external_plugins: Vec::new(),
                limits: BrokerLimits::default(),
                log: LogConfig::default(),
                // Mosquitto src/conf.c: config__parse_args.
                user: "mosquitto".into(),
                pid_file: None,
                sys_interval: 10,
                enable_control_api: false,
                persistence: PersistenceConfig::default(),
                storage_kms: None,
                aws_iot_config: None,
                cluster: None,
                shared_database: None,
                cluster_kubernetes_rollout: None,
                auto_recover: true,
                auto_recover_timeout: None,
                notices: Vec::new(),
            },
            plugin_references: Vec::new(),
            listener_sources: Vec::new(),
            bridge_sources: Vec::new(),
            bridge_names: BTreeSet::new(),
            plugins: Vec::new(),
            named_plugins: BTreeMap::new(),
            reloading: false,
            log_dest_seen: false,
            log_type_seen: false,
            log_file_seen: false,
            auto_recover_seen: false,
            cluster: None,
        }
    }
}

impl Parser {
    fn finish(mut self) -> Result<ServerConfig, ServerError> {
        let mut bridge_ids = BTreeSet::new();
        for (bridge, (path, index)) in self.config.bridges.iter_mut().zip(&self.bridge_sources) {
            let error_at = |error: ParseError| error.at_scope(path, &format!("$.bridges[{index}]"));
            bridge::finish(bridge).map_err(error_at)?;
            if !bridge_ids.insert(bridge.local_clientid.as_str()) {
                return Err(error_at(ParseError(format!(
                    "Bridge local_clientid '{}' is not unique. Try changing or setting the local_clientid value for one of the bridges.",
                    bridge.local_clientid,
                ))));
            }
        }
        drop(bridge_ids);
        if let Some(db) = &self.config.shared_database {
            if self.cluster.is_some()
                || self.config.persistence.enabled
                || self.config.storage_kms.is_some()
                || self.config.aws_iot_config.is_some()
                || self.auto_recover_seen
                || self.config.auto_recover_timeout.is_some()
            {
                return Err(ServerError::Arguments(
                    "shared_database cannot be combined with cluster, standalone persistence, storage_kms, aws_iot_config or auto_recover settings.".into(),
                ));
            }
            if db.node_id <= 0
                || db.connection_file.as_os_str().is_empty()
                || db
                    .cafile
                    .as_ref()
                    .is_some_and(|path| path.as_os_str().is_empty())
            {
                return Err(ServerError::Arguments(
                    "shared_database requires a positive node_id and nonempty file paths.".into(),
                ));
            }
            self.config.auto_recover = false;
        }
        if let Some((path, mut section)) = self.cluster.take() {
            let rollout = section.kubernetes_rollout.take();
            let mut cluster = section
                .finish()
                .map_err(|error| error.at_scope(&path, "$.cluster"))?;
            if let Some(names) = rollout {
                if names.len() != cluster.peers.len()
                    || !cluster.peers.contains_key(&cluster.node_id)
                {
                    return Err(ParseError(
                        "'kubernetes_rollout' requires one StatefulSet per configured voter, including this node.".into(),
                    )
                    .at_scope(&path, "$.cluster"));
                }
                self.config.cluster_kubernetes_rollout =
                    Some(cluster.peers.keys().copied().zip(names).collect());
            }
            if !self.auto_recover_seen {
                // A membership change can intentionally omit this node.
                self.config.auto_recover = cluster.peers.contains_key(&cluster.node_id);
            }
            cluster.auto_recover = self.config.auto_recover;
            cluster.auto_recover_timeout = self.config.auto_recover_timeout;
            cluster
                .validate_auto_recover()
                .map_err(|error| ParseError(error.to_string()).at_scope(&path, "$.cluster"))?;
            self.config.cluster = Some(cluster);
            if self.config.persistence.enabled {
                self.config.notices.push(
                    "Ignoring standalone persistence in cluster mode; state is durable in Raft."
                        .into(),
                );
            }
        }
        if self.config.storage_kms.is_some() {
            match self.config.cluster.as_ref() {
                Some(cluster) if cluster.auto_recover => {
                    return Err(ServerError::Arguments(
                        "storage_kms requires auto_recover false in cluster mode.".into(),
                    ));
                }
                Some(_) if self.config.persistence.enabled => {
                    return Err(ServerError::Arguments(
                        "storage_kms does not import plaintext standalone persistence into Raft."
                            .into(),
                    ));
                }
                None if !self.config.persistence.enabled => {
                    return Err(ServerError::Arguments(
                        "storage_kms requires persistence or cluster storage.".into(),
                    ));
                }
                _ => {}
            }
        }
        if !self.config.auto_recover && self.config.auto_recover_timeout.is_some() {
            return Err(ServerError::Arguments(
                "'auto_recover_timeout' requires 'auto_recover' to be true.".into(),
            ));
        }
        // Mosquitto src/conf.c: config__check_bridges validates TLS file pairs
        // for every listener and config__check_proxy checks PROXY v2 separately.
        for (listener, (path, index)) in self.config.listeners.iter().zip(&self.listener_sources) {
            let tls = &listener.tls;
            let fail = |message: &str| {
                ParseError(message.into()).at_scope(path, &format!("$.listeners[{index}]"))
            };
            if listener.aws_iot_domain.is_some() && self.config.aws_iot_config.is_none() {
                return Err(fail("'aws_iot_domain' requires 'aws_iot_config'."));
            }
            let rewrites_identity = tls.use_identity_as_username
                || tls.use_subject_as_username
                || listener.use_username_as_clientid;
            if tls.aws_iot_certificate {
                if self.config.aws_iot_config.is_none() {
                    return Err(fail("'aws_iot_certificate' requires 'aws_iot_config'."));
                }
                if tls.certfile.is_none()
                    || tls.keyfile.is_none()
                    || (tls.cafile.is_none() && tls.capath.is_none())
                    || !tls.require_certificate
                {
                    return Err(fail(
                        "'aws_iot_certificate' requires certfile, keyfile, cafile or capath, and require_certificate: true.",
                    ));
                }
                if listener.enable_proxy_protocol.is_some()
                    || rewrites_identity
                    || listener.mount_point.is_some()
                {
                    return Err(fail(
                        "'aws_iot_certificate' cannot be combined with PROXY protocol, username/client ID mapping, or a mount point.",
                    ));
                }
                if listener.protocol == ListenerProtocol::HttpApi {
                    return Err(fail(
                        "'aws_iot_certificate' requires an MQTT or WebSocket listener.",
                    ));
                }
            }
            if let Some(jitr) = &tls.aws_iot_jitr {
                if listener.protocol != ListenerProtocol::Mqtt
                    || listener.port == 0
                    || listener.unix_socket_path.is_some()
                    || !tls.aws_iot_certificate
                    || tls.disable_client_cert_date_checks
                    || tls.cafile.is_none()
                    || tls.capath.is_some()
                    || listener.aws_iot_websocket.is_some()
                    || listener.aws_iot_authorizer.is_some()
                {
                    return Err(fail(
                        "'aws_iot_jitr' requires direct TCP MQTT, aws_iot_certificate, cafile without capath, and client certificate date checks.",
                    ));
                }
                if listener
                    .aws_iot_domain
                    .as_ref()
                    .is_some_and(|domain| !jitr.sni.eq_ignore_ascii_case(&domain.domain_name))
                {
                    return Err(fail(
                        "'aws_iot_jitr' SNI must match the AWS IoT domain name.",
                    ));
                }
            }
            let authority_mode = match (&listener.aws_iot_websocket, &listener.aws_iot_authorizer) {
                (Some(_), Some(_)) => {
                    return Err(fail(
                        "'aws_iot_authorizer' cannot be combined with 'aws_iot_websocket'.",
                    ));
                }
                (Some(authority), None) => Some(("aws_iot_websocket", authority)),
                (None, Some(authority)) => Some(("aws_iot_authorizer", authority)),
                (None, None) => None,
            };
            if let Some((option, authority)) = authority_mode {
                let parsed = crate::iot_endpoint::parse_authority(authority).ok_or_else(|| {
                    fail(&format!(
                        "'{option}' requires a hostname or IP authority with an optional nonzero port.",
                    ))
                })?;
                if option == "aws_iot_authorizer"
                    && !matches!(
                        rustls::pki_types::ServerName::try_from(parsed.host()),
                        Ok(rustls::pki_types::ServerName::DnsName(_))
                    )
                {
                    return Err(fail(
                        "'aws_iot_authorizer' requires a DNS hostname for TLS SNI; IP literals are unsupported.",
                    ));
                }
                if self.config.aws_iot_config.is_none() {
                    return Err(fail(&format!("'{option}' requires 'aws_iot_config'.")));
                }
                let (protocol_allowed, protocol_description) = match option {
                    "aws_iot_websocket" => (
                        listener.protocol == ListenerProtocol::Websockets,
                        "a WebSocket",
                    ),
                    _ => (
                        matches!(
                            listener.protocol,
                            ListenerProtocol::Mqtt | ListenerProtocol::Websockets
                        ),
                        "an MQTT or WebSocket",
                    ),
                };
                if !protocol_allowed
                    || listener.port == 0
                    || tls.certfile.is_none()
                    || tls.keyfile.is_none()
                {
                    return Err(fail(&format!(
                        "'{option}' requires {protocol_description} TCP listener with certfile and keyfile.",
                    )));
                }
                if listener.enable_proxy_protocol.is_some()
                    || tls.require_certificate
                    || tls.aws_iot_certificate
                    || rewrites_identity
                    || listener.mount_point.is_some()
                {
                    return Err(fail(&format!(
                        "'{option}' cannot be combined with PROXY protocol, client certificate authentication, username/client ID mapping, or a mount point.",
                    )));
                }
            }
            let location = || format!(" (at {}, $.listeners[{index}])", path.display());
            listener
                .proxy_options()
                .map_err(|error| ServerError::Arguments(format!("{error}{}", location())))?;
            let message = match (&tls.certfile, &tls.keyfile) {
                (Some(_), None) | (None, Some(_)) => {
                    "Both certfile and keyfile must be provided to enable a TLS listener."
                }
                (None, None) if tls.cafile.is_some() => {
                    "cafile specified without certfile and keyfile."
                }
                (None, None) if tls.capath.is_some() => {
                    "capath specified without certfile and keyfile."
                }
                _ => continue,
            };
            return Err(ServerError::Tls {
                port: listener.port,
                message: format!("{message}{}", location()),
            });
        }

        // Mosquitto src/conf.c: config__read/config__check; src/listeners.c: listeners__add_local.
        let config = &mut self.config;
        if config.local_only {
            config.security.allow_anonymous.get_or_insert(true);
            let mut listener = ServerConfig::local_listener(DEFAULT_PORT);
            listener.security.allow_anonymous = config.security.allow_anonymous;
            config.listeners = vec![listener];
        } else {
            if !config.per_listener_settings {
                config.security.allow_anonymous.get_or_insert(false);
            }
            for listener in &mut config.listeners {
                if config.per_listener_settings {
                    listener.security.allow_anonymous.get_or_insert(false);
                }
                listener.security.auto_id_prefix.get_or_insert_with(|| {
                    config
                        .security
                        .auto_id_prefix
                        .clone()
                        .unwrap_or_else(|| "auto-".into())
                });
            }
        }
        self.finish_plugins()?;
        Ok(self.config)
    }

    fn read(&mut self, input: &[u8], path: &Path) -> Result<(), ServerError> {
        let mut remaining = MAX_JSON_BYTES
            .checked_sub(input.len())
            .ok_or_else(|| config_size_error(path))?;
        let main = read_document(input, path)?;
        let mut documents = vec![(path.to_owned(), main)];
        if let Some(value) = member(&documents[0].1, "include_dir") {
            let dir = value.path().map_err(|error| error.at_scope(path, "$"))?;
            for file in include_files(&dir)? {
                let bytes = read_file(&file, remaining)?;
                remaining -= bytes.len();
                let object = read_document(&bytes, &file)?;
                if object.contains_key("include_dir") {
                    return Err(ParseError(
                        "The include_dir option is only valid in the main configuration file."
                            .into(),
                    )
                    .at_scope(&file, "$"));
                }
                documents.push((file, object));
            }
        }

        // Establish the security mode before consuming any root or listener
        // credentials. As before, once enabled, a later file cannot disable it.
        for (path, object) in &documents {
            if let Some(value) = member(object, "per_listener_settings") {
                let enabled = value.boolean().map_err(|error| error.at_scope(path, "$"))?;
                self.config.per_listener_settings |= enabled;
            }
        }

        for (path, object) in &documents {
            self.document(path, object)?;
        }
        Ok(())
    }

    fn document(&mut self, path: &Path, object: &Object) -> Result<(), ServerError> {
        let root = |error: ParseError| error.at_scope(path, "$");
        exclusive(object, "packet_buffer_size", "websockets_headers_size").map_err(root)?;
        exclusive(object, "persistence", "retained_persistence").map_err(root)?;

        if let Some(value) = member(object, "cluster") {
            let (_, section) = self
                .cluster
                .get_or_insert_with(|| (path.into(), ClusterSection::default()));
            section
                .apply(value)
                .map_err(|error| error.at_scope(path, "$.cluster"))?;
        }
        if let Some(value) = member(object, "plugins") {
            self.root_plugins(value, path)?;
        }
        if let Some(value) = member(object, "listeners") {
            for (index, json) in value.array().map_err(root)?.iter().enumerate() {
                let scope = format!("$.listeners[{index}]");
                let object = Value::new("listener", json)
                    .object()
                    .map_err(|error| error.at_scope(path, &scope))?;
                let listener = self
                    .listener(object)
                    .map_err(|error| error.at_scope(path, &scope))?;
                if object.contains_key("dhparamfile") {
                    self.config
                        .notices
                        .push("Warning: dhparamfile is no longer required.".into());
                }
                let listener_index = self.config.listeners.len();
                self.config.local_only = false;
                self.config.listeners.push(listener);
                self.listener_sources.push((path.into(), index));
                if let Some(value) = member(object, "plugins") {
                    self.listener_plugins(value, listener_index, path, &scope)?;
                }
            }
        }
        if let Some(value) = member(object, "bridges") {
            for (index, json) in value.array().map_err(root)?.iter().enumerate() {
                let scope = format!("$.bridges[{index}]");
                let bridge = bridge::parse(Value::new("bridge", json), &mut self.config.notices)
                    .map_err(|error| error.at_scope(path, &scope))?;
                if !self.bridge_names.insert(bridge.name.clone()) {
                    return Err(
                        ParseError(format!("Duplicate bridge name '{}'.", bridge.name))
                            .at_scope(path, &scope),
                    );
                }
                self.config.bridges.push(bridge);
                self.bridge_sources.push((path.into(), index));
            }
        }
        for (name, json) in object {
            self.global(Value::new(name, json)).map_err(root)?;
        }
        Ok(())
    }

    fn listener(&self, object: &Object) -> ParseResult<ListenerConfig> {
        exclusive(object, "max_qos", "maximum_qos")?;
        exclusive(object, "allow_anonymous", "listener_allow_anonymous")?;
        exclusive(object, "auto_id_prefix", "listener_auto_id_prefix")?;
        let port = required(object, "port")?.uint16()?;
        let host = member(object, "host").map(Value::string).transpose()?;
        let unix_socket_path = member(object, "unix_socket_path")
            .map(Value::path)
            .transpose()?;
        if port == 0 {
            if !cfg!(unix) || unix_socket_path.is_none() || host.is_some() {
                return Err(
                    "A listener with port 0 requires a Unix socket path and no host.".into(),
                );
            }
        } else if unix_socket_path.is_some() {
            return Err("'unix_socket_path' is only valid for a listener with port 0.".into());
        }
        let mut listener = ListenerConfig {
            port,
            host,
            unix_socket_path,
            ..ListenerConfig::default()
        };
        for (name, json) in object {
            let v = Value::new(name, json);
            match v.name {
                "port" | "host" | "unix_socket_path" | "plugins" => (),
                "listener_allow_anonymous" | "listener_auto_id_prefix" => {
                    security_option(&mut listener.security, v)?;
                }
                "allow_anonymous"
                | "allow_zero_length_clientid"
                | "auto_id_prefix"
                | "password_file"
                | "acl_file" => {
                    if !self.config.per_listener_settings {
                        return Err(format!(
                            "Listener-local '{name}' requires 'per_listener_settings' to be true."
                        )
                        .into());
                    }
                    security_option(&mut listener.security, v)?;
                }
                "mount_point" => {
                    let mount = v.string()?;
                    mqx_topic::validate_topic_name(&mount).map_err(|_| {
                        ParseError(format!("Invalid 'mount_point' value ({mount}). Does it contain a wildcard character?"))
                    })?;
                    listener.mount_point = Some(mount);
                }
                "accept_protocol_versions" => {
                    let versions = v.array()?;
                    if versions.is_empty() {
                        return Err(empty(name));
                    }
                    listener.disable_protocol_v3 = true;
                    listener.disable_protocol_v4 = true;
                    listener.disable_protocol_v5 = true;
                    for version in versions {
                        match Value::new(name, version).integer()? {
                            3 => listener.disable_protocol_v3 = false,
                            4 => listener.disable_protocol_v4 = false,
                            5 => listener.disable_protocol_v5 = false,
                            bad => return Err(invalid(name, bad)),
                        }
                    }
                }
                "max_topic_alias" => listener.max_topic_alias = v.uint16()?,
                "max_topic_alias_broker" => listener.max_topic_alias_broker = v.uint16()?,
                "cafile" => listener.tls.cafile = Some(v.path()?),
                "tls_version" => {
                    listener.tls.version = match v.text()? {
                        "tlsv1.2" => TlsVersion::Tls12OrNewer,
                        "tlsv1.3" => TlsVersion::Tls13,
                        version => {
                            return Err(format!("Unsupported tls_version \"{version}\".").into());
                        }
                    };
                }
                "websockets_origin" => {
                    for origin in v.array()? {
                        listener
                            .websockets_origins
                            .push(Value::new(name, origin).string()?);
                    }
                }
                "http_dir" => {
                    let path = v.path()?;
                    listener.http_dir = Some(path.canonicalize().map_err(|error| {
                        ParseError(format!(
                            "Unable to resolve 'http_dir' '{}': {error}",
                            path.display()
                        ))
                    })?);
                }
                "enable_proxy_protocol" => {
                    listener.enable_proxy_protocol =
                        Some(ProxyProtocol::try_from(v.integer()?).map_err(|_| {
                            ParseError::from("enable_proxy_protocol must be 1 or 2.")
                        })?);
                }
                "proxy_protocol_v2_require_tls" => {
                    listener.proxy_protocol_v2_require_tls = v.boolean()?
                }
                "protocol" => {
                    listener.protocol = match v.text()? {
                        "mqtt" => ListenerProtocol::Mqtt,
                        "websockets" => ListenerProtocol::Websockets,
                        "http_api" => ListenerProtocol::HttpApi,
                        bad => return Err(invalid(name, bad)),
                    };
                }
                "socket_domain" => {
                    listener.socket_domain = match v.text()? {
                        "ipv4" => SocketDomain::Ipv4,
                        "ipv6" => SocketDomain::Ipv6,
                        bad => return Err(invalid(name, bad)),
                    };
                }
                "max_connections" => listener.max_connections = v.nonnegative()?,
                "max_qos" | "maximum_qos" => {
                    listener.max_qos =
                        v.range(0, 2, "'max_qos' must be between 0 and 2 inclusive.")? as u8;
                }
                "bind_interface" => {
                    if !cfg!(target_os = "linux") {
                        return Err(unsupported(name, "interface binding on this platform"));
                    }
                    listener.bind_interface = Some(v.string()?);
                }
                "capath" => listener.tls.capath = Some(v.path()?),
                "certfile" => listener.tls.certfile = Some(v.path()?),
                "keyfile" => listener.tls.keyfile = Some(v.path()?),
                "ciphers" => listener.tls.ciphers = Some(v.string()?),
                "ciphers_tls1.3" => listener.tls.ciphers_tls13 = Some(v.string()?),
                "crlfile" => listener.tls.crlfile = Some(v.path()?),
                "require_certificate" => listener.tls.require_certificate = v.boolean()?,
                "use_identity_as_username" => {
                    listener.tls.use_identity_as_username = v.boolean()?
                }
                "use_subject_as_username" => listener.tls.use_subject_as_username = v.boolean()?,
                "use_username_as_clientid" => listener.use_username_as_clientid = v.boolean()?,
                "disable_client_cert_date_checks" => {
                    listener.tls.disable_client_cert_date_checks = v.boolean()?
                }
                "aws_iot_certificate" => listener.tls.aws_iot_certificate = v.boolean()?,
                "aws_iot_jitr" => {
                    let jitr = v.object()?;
                    for key in jitr.keys() {
                        if !matches!(key.as_str(), "sni" | "ca_certificate_id") {
                            return Err(format!("Unknown 'aws_iot_jitr' member '{key}'.").into());
                        }
                    }
                    let sni = required(jitr, "sni")?.string()?.to_ascii_lowercase();
                    if !matches!(
                        rustls::pki_types::ServerName::try_from(sni.as_str()),
                        Ok(rustls::pki_types::ServerName::DnsName(_))
                    ) {
                        return Err("'aws_iot_jitr' requires a DNS hostname for SNI.".into());
                    }
                    let ca_certificate_id = required(jitr, "ca_certificate_id")?.string()?;
                    if ca_certificate_id.len() != 64
                        || !ca_certificate_id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err("'aws_iot_jitr' ca_certificate_id must be a lowercase SHA-256 fingerprint.".into());
                    }
                    listener.tls.aws_iot_jitr = Some(IotJitr {
                        sni,
                        ca_certificate_id,
                    });
                }
                "aws_iot_websocket" => listener.aws_iot_websocket = Some(v.string()?),
                "aws_iot_authorizer" => listener.aws_iot_authorizer = Some(v.string()?),
                "aws_iot_domain" => {
                    let domain = v.object()?;
                    for key in domain.keys() {
                        if !matches!(
                            key.as_str(),
                            "configuration_name"
                                | "domain_name"
                                | "server_certificate_arn"
                                | "security_policy"
                        ) {
                            return Err(format!("Unknown 'aws_iot_domain' member '{key}'.").into());
                        }
                    }
                    let read_required = |name| -> ParseResult<String> {
                        required(domain, name)
                            .and_then(Value::string)
                            .map_err(|error| format!("'aws_iot_domain': {}", error.0).into())
                    };
                    let security_policy = member(domain, "security_policy")
                        .map(Value::string)
                        .transpose()
                        .map_err(|error| format!("'aws_iot_domain': {}", error.0))?;
                    listener.aws_iot_domain = Some(crate::IotListenerDomain {
                        configuration_name: read_required("configuration_name")?,
                        domain_name: read_required("domain_name")?,
                        server_certificate_arn: read_required("server_certificate_arn")?,
                        security_policy,
                    });
                }
                "dhparamfile" => {
                    // Kept as a deprecated compatibility member; no DH file is needed.
                    v.path()?;
                }
                "tls_keyform" => match v.text()? {
                    "pem" => (),
                    "engine" => return Err(unsupported(name, "OpenSSL engine keys")),
                    bad => return Err(invalid(name, bad)),
                },
                "psk_file" | "psk_hint" => return Err(unsupported(name, "TLS PSK")),
                "tls_engine" | "tls_engine_kpass_sha1" => {
                    return Err(unsupported(name, "OpenSSL engines"));
                }
                _ => return Err(format!("Unknown configuration variable '{name}'.").into()),
            }
        }
        Ok(listener)
    }

    fn global(&mut self, v: Value<'_>) -> ParseResult<()> {
        let name = v.name;
        match name {
            "include_dir"
            | "per_listener_settings"
            | "listeners"
            | "cluster"
            | "plugins"
            | "bridges" => (),
            "shared_database" => {
                if self.config.shared_database.is_some() {
                    return Err("Duplicate 'shared_database'.".into());
                }
                self.config.shared_database = Some(serde::Deserialize::deserialize(v.json)
                    .map_err(|_| ParseError("Invalid shared_database object. Expected node_id, connection_file and optional cafile.".into()))?);
            }
            "storage_kms" => {
                if self.config.storage_kms.is_some() {
                    return Err("Duplicate 'storage_kms'.".into());
                }
                let kms: crate::storage_kms::Config = serde::Deserialize::deserialize(v.json)
                    .map_err(|_| ParseError("Invalid storage_kms object.".into()))?;
                kms.validate()
                    .map_err(|error| ParseError(error.to_string()))?;
                self.config.storage_kms = Some(kms);
            }
            "aws_iot_config" => {
                let path = v.unique_string(self.config.aws_iot_config.is_some())?;
                self.config.aws_iot_config = Some(path.into());
            }
            "auto_recover" if !self.auto_recover_seen => {
                self.config.auto_recover = v.boolean()?;
                self.auto_recover_seen = true;
            }
            "auto_recover_timeout" if self.config.auto_recover_timeout.is_none() => {
                self.config.auto_recover_timeout = Some(Duration::from_millis(v.positive()?));
            }
            "auto_recover" | "auto_recover_timeout" => {
                return Err(format!("Duplicate '{name}' value in configuration.").into());
            }
            "allow_anonymous"
            | "allow_zero_length_clientid"
            | "auto_id_prefix"
            | "password_file"
            | "acl_file" => {
                if self.config.per_listener_settings {
                    return Err(format!("Root '{name}' cannot be used with 'per_listener_settings' set to true; specify it on a listener.").into());
                }
                if name == "auto_id_prefix" {
                    self.deprecated(name, "Please use 'listener_auto_id_prefix' instead.");
                }
                security_option(&mut self.config.security, v)?;
            }
            "clientid_prefixes" => {
                self.deprecated(name, "");
                self.config.limits.clientid_prefixes = Some(v.string()?);
            }
            "allow_duplicate_messages" => {
                self.deprecated(name, "The behaviour will default to true.");
                self.config.limits.allow_duplicate_messages = v.boolean()?;
            }
            "global_max_clients" => self.config.limits.global_max_clients = v.nonnegative()?,
            "global_max_connections" => {
                self.config.limits.global_max_connections = v.nonnegative()?
            }
            "max_inflight_bytes" => self.config.limits.max_inflight_bytes = v.nonnegative()?,
            "max_inflight_messages" => {
                let value = v.integer()?;
                self.config.limits.max_inflight_messages = match value {
                    ..=0 | 65535 => 0,
                    1..=65534 => value as u16,
                    _ => return Err("'max_inflight_messages' must be <= 65535.".into()),
                };
            }
            "max_keepalive" => self.config.limits.max_keepalive = v.uint16()?,
            "max_packet_size" => {
                self.config.limits.max_packet_size =
                    v.range(20, i32::MAX, "'max_packet_size' must be >= 20.")? as usize
            }
            "max_queued_bytes" => self.config.limits.max_queued_bytes = v.nonnegative()?,
            "max_queued_messages" => self.config.limits.max_queued_messages = v.nonnegative()?,
            "message_size_limit" => {
                self.config.notices.push(
                    "Note: It is recommended to replace `message_size_limit` with `max_packet_size`."
                        .into(),
                );
                let value = v.integer()?;
                if !(0..=268_435_455).contains(&value) {
                    return Err(invalid(name, value));
                }
                self.config.limits.message_size_limit = value as usize;
            }
            "persistent_client_expiration" | "retain_max_age" => {
                let allow_zero = name == "retain_max_age";
                if allow_zero && v.json.as_u64() == Some(0) {
                    self.config.limits.retain_max_age = None;
                    return Ok(());
                }
                let value = v.text()?;
                let limit = if name == "retain_max_age" {
                    &mut self.config.limits.retain_max_age
                } else {
                    &mut self.config.limits.persistent_client_expiration
                };
                // MQExtended's opt-outs restore Mosquitto's no-expiry defaults.
                if value == "never" || (allow_zero && value == "0") {
                    *limit = None;
                    return Ok(());
                }
                let unit = match value.as_bytes().last() {
                    Some(b's') => 1,
                    Some(b'h') => 3600,
                    Some(b'd') => 86400,
                    Some(b'w') => 86400 * 7,
                    Some(b'm') => 86400 * 30,
                    Some(b'y') => 86400 * 365,
                    _ => 0,
                };
                let seconds = value
                    .get(..value.len() - 1)
                    .filter(|digits| {
                        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|digits| digits.parse::<u64>().ok())
                    .and_then(|amount| amount.checked_mul(unit))
                    .filter(|&seconds| seconds != 0)
                    .ok_or_else(|| format!("Invalid '{name}' duration in configuration."))?;
                *limit = Some(Duration::from_secs(seconds));
            }
            "queue_qos0_messages" => self.config.limits.queue_qos0_messages = v.boolean()?,
            "retain_available" => self.config.limits.retain_available = v.boolean()?,
            "upgrade_outgoing_qos" => self.config.limits.upgrade_outgoing_qos = v.boolean()?,
            "check_retain_source" => self.config.limits.check_retain_source = v.boolean()?,
            "set_tcp_nodelay" => self.config.set_tcp_nodelay = v.boolean()?,
            "packet_buffer_size" | "websockets_headers_size" => {
                self.config.limits.packet_buffer_size = v.range(
                    0,
                    65535,
                    "Packet buffer size must be between 0 and 65535 inclusive.",
                )? as u16;
            }
            "log_dest" => self.log_dest(v)?,
            "log_file_max_size" => {
                self.config.log.file_max_size = v.unsigned()?;
            }
            "log_type" => self.log_type(v)?,
            "connection_messages" => self.config.log.connection_messages = v.boolean()?,
            "log_timestamp" => self.config.log.timestamp = v.boolean()?,
            "log_timestamp_format" => {
                self.config.log.timestamp_format =
                    Some(v.unique_string(self.config.log.timestamp_format.is_some())?)
            }
            "sys_interval" => self.config.sys_interval = v.uint16()?,
            "log_facility" => {
                let value = v.integer()?;
                if !(0..=7).contains(&value) {
                    return Err(invalid(name, value));
                }
                // Mosquitto src/conf.c: config__read_file_core maps 0–7 to LOG_LOCAL0–7.
                self.config.log.facility = 16 + value as u8;
            }
            // conf.c: config__read_file_core caps the interval in minutes.
            "retain_expiry_interval" => {
                let minutes = v.integer()?;
                if minutes < 1 {
                    return Err("retain_expiry_interval must be >= 1.".into());
                }
                if minutes > 10_000_000 {
                    self.config
                        .notices
                        .push("Warning: retain_expiry_interval being capped at 19 years.".into());
                }
                self.config.limits.retain_expiry_interval =
                    Some(Duration::from_secs(minutes.min(10_000_000) as u64 * 60));
            }
            // conf.c: config__read_file_core clamps negative values to zero.
            "autosave_interval" => {
                self.config.persistence.autosave_interval = v.integer()?.max(0) as u32;
            }
            // Mosquitto src/conf.c: config__read_file_core only parses this
            // directive when built with libwebsockets.
            "websockets_log_level" => {
                v.integer()?;
            }
            "autosave_on_changes" => {
                self.config.persistence.autosave_on_changes = v.boolean()?;
            }
            // Mosquitto src/conf.c: config__read_file_core; user is last-wins,
            // pid_file is unique. Neither is reread into the live process.
            "user" => self.config.user = v.string()?,
            "pid_file" => {
                self.config.pid_file =
                    Some(v.unique_string(self.config.pid_file.is_some())?.into());
            }
            // conf.c: config__read_file_core uses one flag for both spellings.
            "persistence" | "retained_persistence" => {
                self.config.persistence.enabled = v.boolean()?;
            }
            "persistence_file" => {
                self.config.persistence.file = Some(
                    v.unique_string(self.config.persistence.file.is_some())?
                        .into(),
                );
            }
            "persistence_location" => {
                self.config.persistence.location = Some(
                    v.unique_string(self.config.persistence.location.is_some())?
                        .into(),
                );
            }
            "dhparamfile" => {
                v.path()?;
                self.config
                    .notices
                    .push("Warning: dhparamfile is no longer required.".into());
            }
            "retry_interval" => {
                v.integer()?;
                self.config
                    .notices
                    .push("Warning: The 'retry_interval' option is no longer available.".into());
            }
            "memory_high_watermark" => {
                let bytes = v.unsigned()?;
                if bytes != 0 && !cfg!(target_os = "linux") {
                    return Err(unsupported(name, "RSS monitoring requires Linux procfs"));
                }
                self.config.limits.memory_high_watermark = bytes;
            }
            "memory_limit" => {
                let value = v.unsigned()?;
                if value > 0 {
                    return Err(unsupported(name, "a process-wide allocation limit"));
                }
            }
            "enable_control_api" => self.config.enable_control_api = v.boolean()?,
            "port" | "bind_address" => {
                return Err(format!(
                    "Set '{name}' on an explicit listener using 'port' or 'host'."
                )
                .into());
            }
            _ => return Err(format!("Unknown configuration variable '{name}'.").into()),
        }
        Ok(())
    }

    fn deprecated(&mut self, name: &str, alternative: &str) {
        // src/conf.c: OPTION_DEPRECATED keeps the space before an empty alternative.
        self.config.notices.push(format!(
            "The '{name}' option is now deprecated and will be removed in version 3.0. {alternative}"
        ));
    }

    fn log_dest(&mut self, v: Value<'_>) -> ParseResult<()> {
        if !self.log_dest_seen {
            self.log_dest_seen = true;
            self.config.log.destinations.clear();
        }
        for json in v.array()? {
            let value = Value::new(v.name, json);
            let dest = if json.is_object() {
                let file = value.object()?;
                let path = required(file, "file")?.path()?;
                if file.len() != 1 {
                    return Err("'log_dest' file object may contain only 'file'.".into());
                }
                if self.log_file_seen {
                    return Err("Duplicate \"log_dest file\" value.".into());
                }
                self.log_file_seen = true;
                LogDestination::File(path)
            } else {
                match value.text()? {
                    "none" => {
                        self.config.log.destinations.clear();
                        continue;
                    }
                    "stderr" => LogDestination::Stderr,
                    "stdout" => LogDestination::Stdout,
                    "syslog" => LogDestination::Syslog,
                    "topic" => LogDestination::Topic,
                    "dlt" => LogDestination::Dlt,
                    bad => return Err(invalid(v.name, bad)),
                }
            };
            self.config.log.destinations.insert(dest);
        }
        Ok(())
    }

    fn log_type(&mut self, v: Value<'_>) -> ParseResult<()> {
        if !self.log_type_seen {
            self.log_type_seen = true;
            self.config.log.types.clear();
        }
        for json in v.array()? {
            let kind = match Value::new(v.name, json).text()? {
                "none" => {
                    self.config.log.types.clear();
                    continue;
                }
                "all" => {
                    self.config.log.verbose();
                    continue;
                }
                "error" => LogType::Error,
                "warning" => LogType::Warning,
                "notice" => LogType::Notice,
                "information" => LogType::Information,
                "debug" => LogType::Debug,
                "subscribe" => LogType::Subscribe,
                "unsubscribe" => LogType::Unsubscribe,
                "internal" => LogType::Internal,
                "websockets" => LogType::Websockets,
                bad => return Err(invalid(v.name, bad)),
            };
            self.config.log.types.insert(kind);
        }
        Ok(())
    }
}

#[derive(Default)]
struct ClusterSection {
    node_id: Option<u64>,
    bind: Option<SocketAddr>,
    peers: BTreeMap<u64, SocketAddr>,
    join: Option<bool>,
    membership_generation: Option<u64>,
    kubernetes_rollout: Option<Vec<String>>,
    data_dir: Option<PathBuf>,
    heartbeat: Option<Duration>,
    election: Option<(Duration, Duration)>,
    lease_interval: Option<Duration>,
    lease_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    cafile: Option<PathBuf>,
    certfile: Option<PathBuf>,
    keyfile: Option<PathBuf>,
    insecure_plaintext: Option<bool>,
    max_snapshot_size: Option<u64>,
    storage_reserve: Option<u64>,
}

impl ClusterSection {
    fn apply(&mut self, value: Value<'_>) -> ParseResult<()> {
        fn address(value: Value<'_>) -> ParseResult<SocketAddr> {
            let text = value.text()?;
            text.parse::<SocketAddr>()
                .ok()
                .filter(|addr| addr.port() != 0)
                .ok_or_else(|| invalid(value.name, text))
        }

        for (name, json) in value.object()? {
            let v = Value::new(name, json);
            let duration = || v.positive().map(Duration::from_millis);
            match v.name {
                "data_dir" | "cafile" | "certfile" | "keyfile" => {
                    let field = match v.name {
                        "data_dir" => &mut self.data_dir,
                        "cafile" => &mut self.cafile,
                        "certfile" => &mut self.certfile,
                        _ => &mut self.keyfile,
                    };
                    *field = Some(v.unique_string(field.is_some())?.into());
                }
                "node_id" if self.node_id.is_none() => self.node_id = Some(v.positive()?),
                "bind" if self.bind.is_none() => self.bind = Some(address(v)?),
                "join" if self.join.is_none() => self.join = Some(v.boolean()?),
                "membership_generation" if self.membership_generation.is_none() => {
                    self.membership_generation = Some(v.unsigned()?);
                }
                "peers" => {
                    for (key, json) in v.object()? {
                        let id = key
                            .parse::<u64>()
                            .ok()
                            .filter(|&id| id > 0 && key.bytes().all(|byte| byte.is_ascii_digit()))
                            .ok_or_else(|| invalid("peers node id", key))?;
                        let addr = address(Value::new(key, json))?;
                        if addr.ip().is_unspecified() {
                            return Err(format!("'peers' address {addr} must be routable.").into());
                        }
                        if self.peers.contains_key(&id) {
                            return Err(format!("Duplicate 'peers' node id {id}.").into());
                        }
                        if self.peers.values().any(|other| *other == addr) {
                            return Err(format!("Duplicate 'peers' address {addr}.").into());
                        }
                        self.peers.insert(id, addr);
                    }
                }
                "kubernetes_rollout" if self.kubernetes_rollout.is_none() => {
                    let mut unique = BTreeSet::new();
                    let names = v
                        .array()?
                        .iter()
                        .map(|json| {
                            let text = Value::new(name, json).text()?;
                            // Leave room for the "-0" Pod suffix.
                            if !valid_dns_label(text, 61) || !unique.insert(text) {
                                return Err(invalid(name, text));
                            }
                            Ok(text.to_owned())
                        })
                        .collect::<ParseResult<Vec<_>>>()?;
                    if names.is_empty() {
                        return Err(empty(name));
                    }
                    self.kubernetes_rollout = Some(names);
                }
                "heartbeat_interval" if self.heartbeat.is_none() => {
                    self.heartbeat = Some(duration()?)
                }
                "election_timeout" if self.election.is_none() => {
                    let [min, max] = v.array()? else {
                        return Err(
                            "'election_timeout' requires [minimum, maximum] in milliseconds."
                                .into(),
                        );
                    };
                    self.election = Some((
                        Duration::from_millis(Value::new(name, min).positive()?),
                        Duration::from_millis(Value::new(name, max).positive()?),
                    ));
                }
                "lease_interval" if self.lease_interval.is_none() => {
                    self.lease_interval = Some(duration()?)
                }
                "lease_timeout" if self.lease_timeout.is_none() => {
                    self.lease_timeout = Some(duration()?)
                }
                "request_timeout" if self.request_timeout.is_none() => {
                    self.request_timeout = Some(duration()?)
                }
                "insecure_plaintext" if self.insecure_plaintext.is_none() => {
                    self.insecure_plaintext = Some(v.boolean()?)
                }
                "max_snapshot_size" if self.max_snapshot_size.is_none() => {
                    let size = v.positive()?;
                    if size > MAX_SNAPSHOT_SIZE {
                        return Err(format!(
                            "'{name}' must be between 1 and {MAX_SNAPSHOT_SIZE} bytes."
                        )
                        .into());
                    }
                    self.max_snapshot_size = Some(size);
                }
                "storage_reserve" if self.storage_reserve.is_none() => {
                    let size = v.unsigned()?;
                    if size > MAX_STORAGE_RESERVE {
                        return Err(format!(
                            "'{name}' must be between 0 and {MAX_STORAGE_RESERVE} bytes."
                        )
                        .into());
                    }
                    self.storage_reserve = Some(size);
                }
                "node_id"
                | "bind"
                | "join"
                | "membership_generation"
                | "kubernetes_rollout"
                | "heartbeat_interval"
                | "election_timeout"
                | "lease_interval"
                | "lease_timeout"
                | "request_timeout"
                | "insecure_plaintext"
                | "max_snapshot_size"
                | "storage_reserve" => {
                    return Err(format!("Duplicate '{name}' value in configuration.").into());
                }
                _ => return Err(format!("Unknown configuration variable '{name}'.").into()),
            }
        }
        Ok(())
    }

    fn finish(self) -> ParseResult<ClusterConfig> {
        let requires = |option| ParseError(format!("Cluster configuration requires '{option}'."));
        let id = self.node_id.ok_or_else(|| requires("node_id"))?;
        let bind = self.bind.ok_or_else(|| requires("bind"))?;
        let data_dir = self.data_dir.ok_or_else(|| requires("data_dir"))?;
        let join = self.join.unwrap_or(false);
        let generation = self.membership_generation.unwrap_or(0);
        if (join || generation == 0) && !self.peers.contains_key(&id) {
            return Err(
                format!("Cluster configuration requires a 'peers' entry for node {id}.").into(),
            );
        }
        if self.peers.is_empty() || (join && self.peers.len() < 2) {
            return Err("Cluster configuration requires peers, including an existing seed when 'join' is true.".into());
        }
        let allow_plaintext = self.insecure_plaintext == Some(true);
        let security = match (self.cafile, self.certfile, self.keyfile) {
            (Some(_), Some(_), Some(_)) if allow_plaintext => {
                return Err(
                    "'insecure_plaintext' cannot be enabled with cluster TLS files.".into(),
                );
            }
            (Some(ca_file), Some(cert_file), Some(key_file)) => ClusterSecurity::Tls {
                ca_file,
                cert_file,
                key_file,
            },
            (None, None, None) if allow_plaintext => {
                // A plaintext opt-in is not an opt-in to exposing it on every interface.
                if bind.ip().to_canonical().is_unspecified() {
                    return Err("A wildcard 'bind' requires cluster TLS.".into());
                }
                ClusterSecurity::InsecurePlaintext
            }
            (None, None, None) => {
                return Err("Cluster transport requires 'cafile', 'certfile', and 'keyfile'. Use peer certificates with Common Name mqx-node-<id>, or explicitly set 'insecure_plaintext' to true on an isolated network.".into());
            }
            _ => {
                return Err(
                    "Cluster TLS requires 'cafile', 'certfile', and 'keyfile' together.".into(),
                );
            }
        };
        let mut config = ClusterConfig::new(id, bind, self.peers, data_dir, security);
        config.join = join;
        config.membership_generation = generation;
        if let Some(interval) = self.heartbeat {
            config.heartbeat_interval = interval;
        }
        if let Some((min, max)) = self.election {
            config.election_timeout_min = min;
            config.election_timeout_max = max;
        }
        if config.election_timeout_min >= config.election_timeout_max {
            return Err("'election_timeout' minimum must be less than its maximum.".into());
        }
        if config.election_timeout_min <= config.heartbeat_interval {
            return Err("'election_timeout' minimum must exceed 'heartbeat_interval'.".into());
        }
        if let Some(interval) = self.lease_interval {
            config.lease_interval = interval;
        }
        if let Some(timeout) = self.lease_timeout {
            config.lease_timeout = timeout;
        }
        if config.lease_timeout <= config.lease_interval {
            return Err("'lease_timeout' must exceed 'lease_interval'.".into());
        }
        if let Some(timeout) = self.request_timeout {
            config.request_timeout = timeout;
        }
        if let Some(size) = self.max_snapshot_size {
            config.max_snapshot_size = size;
        }
        config.storage_reserve = self.storage_reserve;
        Ok(config)
    }
}

fn security_option(security: &mut SecurityConfig, value: Value<'_>) -> ParseResult<()> {
    match value.name {
        "allow_anonymous" | "listener_allow_anonymous" => {
            security.allow_anonymous = Some(value.boolean()?)
        }
        "allow_zero_length_clientid" => security.allow_zero_length_clientid = value.boolean()?,
        "auto_id_prefix" | "listener_auto_id_prefix" => {
            security.auto_id_prefix = Some(value.prefix(security.auto_id_prefix.is_some())?);
        }
        "password_file" => security.password_file = Some(value.path()?),
        "acl_file" => security.acl_file = Some(value.path()?),
        _ => unreachable!("checked security member"),
    }
    Ok(())
}

fn c_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n' | '\u{000b}' | '\u{000c}')
}

pub fn parse_command_line_port(value: &str, already_specified: usize) -> Result<u16, ServerError> {
    // Mosquitto src/conf.c: config__parse_args uses decimal atoi(), not the config's strtol().
    let port = atoi(value);
    let port = u16::try_from(port)
        .ok()
        .filter(|&port| port != 0)
        .ok_or_else(|| {
            ServerError::Arguments(format!("Error: Invalid port specified ({port})."))
        })?;
    if already_specified >= CMD_PORT_LIMIT {
        return Err(ServerError::Arguments(format!(
            "Error: Only {CMD_PORT_LIMIT} ports can be specified on the command line."
        )));
    }
    Ok(port)
}

fn atoi(s: &str) -> i32 {
    decimal_prefix(s).unwrap_or(0) as i32
}

fn decimal_prefix(s: &str) -> Option<i64> {
    let s = s.trim_start_matches(c_space);
    let start = usize::from(s.starts_with(['-', '+']));
    let count = s.as_bytes()[start..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if count == 0 {
        return None;
    }
    Some(s[..start + count].parse().unwrap_or_else(|_| {
        if s.starts_with('-') {
            i64::MIN
        } else {
            i64::MAX
        }
    }))
}

fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>, ServerError> {
    let fail = |source| ServerError::File {
        operation: "Unable to open config file",
        path: path.into(),
        source,
    };
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // An include or the main file may have been replaced between reloads.
        // Do not stop the signal/watchdog loop waiting for a FIFO writer.
        options.custom_flags(nix::libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(fail)?;
    let metadata = file.metadata().map_err(fail)?;
    if !metadata.is_file() {
        return Err(fail(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    if metadata.len() > limit as u64 {
        return Err(config_size_error(path));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    // Also bound the read when the file grows or reports a stale length.
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    if bytes.len() > limit {
        return Err(config_size_error(path));
    }
    Ok(bytes)
}

fn config_size_error(path: &Path) -> ServerError {
    ServerError::Config {
        path: path.into(),
        line: 1,
        message: "The combined JSON configuration exceeds 64 MiB.".into(),
    }
}

fn read_document(input: &[u8], path: &Path) -> Result<Object, ServerError> {
    let Unique(json) = serde_json::from_slice(input).map_err(|error| ServerError::Config {
        path: path.into(),
        line: error.line().max(1),
        message: format!("Invalid JSON configuration: {error}"),
    })?;
    match json {
        Json::Object(object) => Ok(object),
        _ => Err(ParseError("The configuration must be a JSON object.".into()).at_scope(path, "$")),
    }
}

fn include_files(path: &Path) -> Result<Vec<PathBuf>, ServerError> {
    let fail = |source| ServerError::File {
        operation: "Unable to open include_dir",
        path: path.into(),
        source,
    };
    let mut files = Vec::new();
    for entry in fs::read_dir(path).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let path = entry.path();
        if path.extension() == Some(OsStr::new("json"))
            && !entry.file_type().map_err(fail)?.is_dir()
        {
            files.push(path);
        }
    }
    // Mosquitto src/conf_includedir.c: scmp_p compares case-insensitively, then case, *per byte*.
    files.sort_unstable_by(|left, right| {
        let left = left.as_os_str().as_encoded_bytes();
        let right = right.as_os_str().as_encoded_bytes();
        for (a, b) in left.iter().zip(right) {
            let order = a
                .to_ascii_uppercase()
                .cmp(&b.to_ascii_uppercase())
                .then_with(|| (*a as i8).cmp(&(*b as i8)));
            if order != Ordering::Equal {
                return order;
            }
        }
        left.len().cmp(&right.len())
    });
    Ok(files)
}

struct ParseError(String);
type ParseResult<T> = Result<T, ParseError>;

impl<T: Into<String>> From<T> for ParseError {
    fn from(message: T) -> Self {
        Self(message.into())
    }
}

impl ParseError {
    fn at_scope(self, path: &Path, scope: &str) -> ServerError {
        ServerError::Arguments(format!(
            "Error: {} (at {}, {scope})",
            self.0,
            path.display()
        ))
    }
}

fn empty(name: &str) -> ParseError {
    format!("Empty '{name}' value in configuration.").into()
}

fn invalid(name: &str, value: impl std::fmt::Display) -> ParseError {
    format!("Invalid '{name}' value ({value}).").into()
}

fn unsupported(name: &str, feature: &str) -> ParseError {
    format!(
        "Unsupported configuration directive '{name}': MQExtended does not implement {feature}."
    )
    .into()
}
