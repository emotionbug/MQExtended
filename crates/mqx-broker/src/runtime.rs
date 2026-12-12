mod bridge;
mod control;
mod database;
mod dynamic_security;
mod external;
mod iot_authorizer;
mod iot_logging;
mod iot_provisioning;
mod proposals;
mod replica;
mod telemetry;
pub use bridge::{BridgeAck, BridgeIdentity, BridgeSession};
pub use database::SharedDatabaseConfig;
pub use iot_authorizer::IotAuthenticator;
pub use iot_provisioning::{FleetProviderFuture, IotFleetProvider};
use replica::Replica;
pub use telemetry::SocketObservation;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use mqx_cluster::{Cluster, ClusterConfig, ClusterError, NodeEvent, NodeStatus, StateMachine};
use mqx_codec::{PacketId, QoS};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Notify, OnceCell, mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior},
};

use crate::{
    BrokerConfig, BrokerError, ConnectionInfo, OLDEST_STATE_VERSION, PeerTransport,
    ReloadableLimits, SECURITY_REVISION, STATE_VERSION, Security, SecurityHandle, connection, fast,
    inbox::{Delivery, Inbox, Offer, Outbound},
    persistence::PersistentState,
    state::{
        BatchEntry, Claim, ClaimToken, Command, Effect, Epoch, Lease, LifecycleConnect,
        LifecycleEnd, Mutations, Operation, Owner, Publication, Reply, ResolvedVerdict, State,
        VerdictKey, VerdictTarget,
    },
    sys::{Metric, ProposalLatency, Traffic},
};

/// Shared MQTT broker. Each active transport is driven by one `serve` call.
#[derive(Clone)]
pub struct Broker(pub(super) Arc<Inner>);

pub(super) struct Inner {
    pub(super) config: Arc<ConfigCell>,
    connection_messages: AtomicBool,
    control_inventory: OnceLock<crate::ControlInventory>,
    pub(super) shutdown: watch::Sender<bool>,
    pub(super) traffic: Traffic,
    sys_interval: watch::Sender<Option<u16>>,
    runtime: Arc<Mutex<Runtime>>,
    log: Log,
    dynamic_security_registration: tokio::sync::Mutex<()>,
    external_enabled: AtomicBool,
    pub(super) memory_pressure: AtomicBool,
}

pub(super) struct ConfigCell {
    startup: Arc<BrokerConfig>,
    effective: RwLock<Arc<BrokerConfig>>,
}

impl ConfigCell {
    fn new(startup: Arc<BrokerConfig>) -> Self {
        Self {
            effective: RwLock::new(startup.clone()),
            startup,
        }
    }

    // The startup config can be borrowed across awaits for non-reloadable options.
    pub(super) fn startup(&self) -> &BrokerConfig {
        &self.startup
    }

    // Never hand out the lock guard: callers hold other locks (runtime,
    // inboxes) in both orders, and a waiting writer blocks new readers.
    pub(super) fn load(&self) -> Arc<BrokerConfig> {
        self.effective.read().unwrap().clone()
    }

    fn update(&self, config: &Arc<BrokerConfig>) {
        *self.effective.write().unwrap() = config.clone();
    }
}

// All backends apply the same MQTT commands. Standalone applies in memory;
// the other modes apply in durable order before confirming a mutation.
enum Log {
    Local {
        started: Instant,
        wall_origin: Duration,
        expiry_changed: watch::Sender<()>,
        transient_acks: AtomicU64,
        watching_changes: AtomicBool,
    },
    Replicated(ReplicatedLog),
}

enum Backend {
    Raft(Box<ClusterConfig>),
    Database(SharedDatabaseConfig),
}

struct ReplicatedLog {
    cluster: Replica,
    iot_membership: Option<Box<mqx_cluster::MembershipControl>>,
    owner: Owner,
    applied: watch::Receiver<u64>,
    clock: watch::Receiver<Option<ClockAnchor>>,
    boot: OnceCell<()>,
    timeout: Duration,
    fence_timeout: Duration,
    proposals: mpsc::Sender<proposals::Proposal>,
    batch_limits: proposals::Limits,
    max_command_size: usize,
    proposal_latency: Box<ProposalLatency>,
    proposal_queue_latency: Box<ProposalLatency>,
    apply_wait: Option<Box<ProposalLatency>>,
}

const CLOCK_REFRESH: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClockAnchor {
    time: Duration,
    at: Instant,
}

impl ClockAnchor {
    fn now(self) -> Duration {
        self.time.saturating_add(self.at.elapsed())
    }
}

fn steer_clock(clock: Option<Duration>, elapsed: Duration, wall: Duration) -> Duration {
    let Some(clock) = clock else { return wall };
    wall.clamp(
        clock.saturating_add(elapsed / 2),
        clock.saturating_add(elapsed.saturating_mul(2)),
    )
}

struct LocalLog {
    state: State,
    security: HashMap<u64, watch::Receiver<Arc<Security>>>,
    security_revision: u64,
    expiry_running: bool,
    persistence_changed: Option<watch::Sender<u64>>,
    effects: Vec<Effect>,
    // Scratch for the publish run under the runtime lock, never a global gate.
    backlogged_recipient: Option<Epoch>,
}

#[derive(Default)]
struct Runtime {
    local: Option<LocalLog>,
    live: HashMap<Epoch, Arc<Live>>,
    pending: HashMap<ClaimToken, Pending>,
    // Only failed or cancelled attempts enter cleanup. Active disconnects
    // still fence snapshot recovery but the retry worker never scans them.
    disconnecting: BTreeMap<Epoch, Disconnect>,
    cleanup: BTreeMap<Epoch, Disconnect>,
    cleanup_changed: Option<watch::Sender<()>>,
    connections: usize,
    listeners: HashMap<usize, usize>,
    transient_drops: i64,
    dynamic_security_path: Option<std::path::PathBuf>,
    dynamic_security_dirty: bool,
    verdict_resolver: Option<external::Resolver>,
    queue_expiry_running: bool,
    iot_confirmations: HashMap<[u8; 16], Option<oneshot::Sender<()>>>,
}

struct PendingIotConfirmation<'a> {
    runtime: &'a Mutex<Runtime>,
    nonce: [u8; 16],
}

impl Drop for PendingIotConfirmation<'_> {
    fn drop(&mut self) {
        self.runtime
            .lock()
            .unwrap()
            .iot_confirmations
            .remove(&self.nonce);
    }
}

struct Pending {
    transient: bool,
    client_id: Arc<str>,
    bridge: bool,
    receive_maximum: Option<u16>,
    peer_address: Option<Arc<str>>,
    live: Option<Arc<Live>>,
}

#[derive(Clone)]
struct Disconnect {
    lease: Lease,
    graceful: bool,
    expiry: Option<u32>,
    now: Duration,
    lifecycle: Option<LifecycleEnd>,
    from_snapshot: bool,
}

pub(super) struct Live {
    pub(super) lease: Lease,
    pub(super) inbox: Option<Mutex<Inbox>>,
    pub(super) taken: AtomicBool,
    pub(super) kicked: AtomicBool,
    pub(super) ready: Notify,
    pub(super) drained: Notify,
    bridge_queue_peak: AtomicUsize,
    peer_address: Option<Arc<str>>,
    sequence: AtomicU64,
    outbox: Mutex<Outbox>,
}

#[derive(Default)]
struct Outbox {
    packets: VecDeque<Outbound>,
    interrupted: bool,
}

impl Outbox {
    fn expire(&mut self, now: Duration) {
        for packet in &mut self.packets {
            if let Outbound::Publish { delivery, id, .. } = packet
                && delivery.message.expired(now)
            {
                // The reservation still owes the socket a result, but no
                // longer needs to retain its payload or MQTT properties.
                *packet = Outbound::Expired(*id);
            }
        }
    }
}

pub(super) enum ClaimResult {
    Accepted(Arc<Live>, bool),
    Full,
    StoragePressure,
    Unauthorized,
    Stale,
}

impl Live {
    fn new(
        lease: Lease,
        transient: bool,
        receive_maximum: Option<u16>,
        peer_address: Option<Arc<str>>,
    ) -> Self {
        Self {
            lease,
            inbox: transient.then(|| {
                let mut inbox = Inbox::default();
                inbox.receive_maximum = receive_maximum;
                Mutex::new(inbox)
            }),
            taken: AtomicBool::new(false),
            kicked: AtomicBool::new(false),
            ready: Notify::new(),
            drained: Notify::new(),
            bridge_queue_peak: AtomicUsize::new(0),
            peer_address,
            sequence: AtomicU64::new(0),
            outbox: Mutex::new(Outbox::default()),
        }
    }

    fn close(&self) {
        self.taken.store(true, Ordering::Release);
        self.ready.notify_one();
        self.drained.notify_waiters();
    }

    async fn yield_to_recipient(&self) {
        // Subscribe before checking the inbox: an ACK can drain it on another
        // worker. Never hold a broker/inbox lock while waiting, or let a dead
        // reader prevent delivery to this publisher's other subscribers.
        let drained = self.drained.notified();
        if !self.taken.load(Ordering::Acquire)
            && self
                .inbox
                .as_ref()
                .is_some_and(|inbox| inbox.lock().unwrap().backlogged())
        {
            let _ = tokio::time::timeout(Duration::from_millis(25), drained).await;
        }
    }

    fn interrupt_outbound(&self) {
        // A snapshot can restore the cursor without the committed send
        // effects. Reconnecting recovers those packets from the inbox.
        let mut outbox = self.outbox.lock().unwrap();
        outbox.packets = VecDeque::new();
        outbox.interrupted = true;
        drop(outbox);
        self.ready.notify_one();
    }

    pub(super) fn check_outbound(&self) -> Result<(), BrokerError> {
        self.reserved_outbox().map(drop)
    }

    fn pop_reserved(&self) -> Result<Option<Outbound>, BrokerError> {
        self.pop_reserved_if(|_| true)
    }

    pub(super) fn has_reserved_if(
        &self,
        fits: impl FnOnce(&Outbound) -> bool,
    ) -> Result<bool, BrokerError> {
        let outbox = self.reserved_outbox()?;
        Ok(!self.taken.load(Ordering::Acquire) && outbox.packets.front().is_some_and(fits))
    }

    pub(super) fn pop_reserved_if(
        &self,
        fits: impl FnOnce(&Outbound) -> bool,
    ) -> Result<Option<Outbound>, BrokerError> {
        let mut outbox = self.reserved_outbox()?;
        if !self.taken.load(Ordering::Acquire) && outbox.packets.front().is_some_and(fits) {
            let packet = outbox.packets.pop_front();
            let len = outbox.packets.len();
            if outbox.packets.capacity() > 256 && len <= outbox.packets.capacity() / 8 {
                outbox.packets.shrink_to((len * 2).max(64));
            }
            Ok(packet)
        } else {
            Ok(None)
        }
    }

    fn reserved_outbox(&self) -> Result<MutexGuard<'_, Outbox>, BrokerError> {
        let outbox = self.outbox.lock().unwrap();
        if outbox.interrupted {
            return Err(ClusterError::WriteUncertain(
                "snapshot skipped outbound send effects".into(),
            )
            .into());
        }
        Ok(outbox)
    }

    fn bridge_queued(&self, pending: usize) {
        if self.bridge_queue_peak.fetch_max(pending, Ordering::Relaxed) < pending {
            self.ready.notify_one();
        }
    }
}

impl Broker {
    pub fn new(config: BrokerConfig) -> Self {
        let config = Arc::new(config);
        Self(Arc::new(Inner {
            config: Arc::new(ConfigCell::new(config.clone())),
            connection_messages: AtomicBool::new(config.connection_messages),
            control_inventory: OnceLock::new(),
            shutdown: watch::Sender::new(false),
            traffic: Traffic::default(),
            sys_interval: watch::Sender::new(None),
            dynamic_security_registration: tokio::sync::Mutex::new(()),
            external_enabled: AtomicBool::new(false),
            memory_pressure: AtomicBool::new(false),
            log: Log::Local {
                started: Instant::now(),
                wall_origin: wall_now(),
                expiry_changed: watch::Sender::new(()),
                transient_acks: AtomicU64::new(0),
                watching_changes: AtomicBool::new(false),
            },
            runtime: Arc::new(Mutex::new(Runtime {
                local: Some(LocalLog {
                    state: State::new(config),
                    security: HashMap::new(),
                    security_revision: SECURITY_REVISION.load(Ordering::Acquire),
                    expiry_running: false,
                    persistence_changed: None,
                    effects: Vec::new(),
                    backlogged_recipient: None,
                }),
                ..Runtime::default()
            })),
        }))
    }

    /// Starts a Raft-backed broker. All peers must use the same broker-wide
    /// configuration and assign the same security IDs to equivalent listeners.
    pub async fn clustered(
        config: BrokerConfig,
        cluster: ClusterConfig,
    ) -> Result<Self, BrokerError> {
        Self::clustered_with_security(config, cluster, &[]).await
    }

    /// Starts a Raft-backed broker with external plugins installed before
    /// recovering the log and snapshots. Pass all external listener handles
    /// on every node, with identical plugin IDs and configuration.
    ///
    /// Call [`Self::register_security`] afterwards to install the listener ACL
    /// files. Standalone brokers only need registration before serving.
    pub async fn clustered_with_security(
        config: BrokerConfig,
        cluster: ClusterConfig,
        security: &[SecurityHandle],
    ) -> Result<Self, BrokerError> {
        Self::replicated(config, Backend::Raft(Box::new(cluster)), security).await
    }

    /// All brokers use one PostgreSQL database. No Raft ports, peer mesh or local WAL.
    pub async fn shared_database(
        config: BrokerConfig,
        database: SharedDatabaseConfig,
        security: &[SecurityHandle],
    ) -> Result<Self, BrokerError> {
        if config.iot.is_some() {
            return Err(ClusterError::InvalidConfig(
                "AWS IoT requires standalone or Raft mode".into(),
            )
            .into());
        }
        Self::replicated(config, Backend::Database(database), security).await
    }

    async fn replicated(
        config: BrokerConfig,
        backend: Backend,
        security: &[SecurityHandle],
    ) -> Result<Self, BrokerError> {
        let (node, tick, timeout, lease, max_command_size, append_size) = match &backend {
            Backend::Raft(cluster) => (
                cluster.node_id,
                cluster.heartbeat_interval,
                cluster.request_timeout,
                cluster.lease_timeout,
                cluster.max_command_size,
                cluster.max_append_size,
            ),
            Backend::Database(database) => (
                database.node_id as u64,
                Duration::from_millis(100),
                database::TIMEOUT,
                database::TIMEOUT,
                mqx_cluster::DEFAULT_MAX_COMMAND_SIZE,
                mqx_cluster::DEFAULT_MAX_APPEND_SIZE,
            ),
        };
        let owner = Owner {
            node,
            incarnation: new_token()?,
        };
        let config = Arc::new(config);
        let config_cell = Arc::new(ConfigCell::new(config.clone()));
        let (cleanup_changed, cleanup) = watch::channel(());
        let runtime = Arc::new(Mutex::new(Runtime {
            cleanup_changed: Some(cleanup_changed),
            ..Runtime::default()
        }));
        let (applied_tx, applied) = watch::channel(0);
        let (clock_tx, clock) = watch::channel(None);
        let (proposals, proposal_rx) = mpsc::channel(128);
        let fence_timeout = timeout.saturating_add(lease);
        if Instant::now().checked_add(fence_timeout).is_none() {
            return Err(ClusterError::InvalidConfig(
                "cluster routing fence timeout is too large".into(),
            )
            .into());
        }
        let batch_limits = proposals::Limits::new(max_command_size, append_size);
        let state = State::new(config.clone());
        for handle in security {
            if let Some((id, plugin)) = &handle.3 {
                state.external_plugins().insert(*id, plugin.clone());
            }
        }
        let machine = Machine {
            state,
            config: config_cell.clone(),
            owner,
            runtime: runtime.clone(),
            applied: applied_tx,
            clock: clock_tx,
        };
        let cluster = match backend {
            Backend::Raft(cluster) => Replica::Raft(Cluster::start(*cluster, machine).await?),
            Backend::Database(db) => {
                Replica::Database(database::Database::start(db, machine).await?)
            }
        };
        if !cluster.read(|machine| {
            crate::iot::compatible_namespace(machine.state.iot.as_deref(), config.iot.as_ref())
        }) {
            cluster.shutdown().await?;
            return Err(BrokerError::IotNamespaceMismatch);
        }
        let broker = Self(Arc::new(Inner {
            connection_messages: AtomicBool::new(config.connection_messages),
            control_inventory: OnceLock::new(),
            config: config_cell,
            runtime,
            shutdown: watch::Sender::new(false),
            traffic: Traffic::default(),
            sys_interval: watch::Sender::new(None),
            dynamic_security_registration: tokio::sync::Mutex::new(()),
            external_enabled: AtomicBool::new(false),
            memory_pressure: AtomicBool::new(false),
            log: Log::Replicated(ReplicatedLog {
                iot_membership: config.iot.as_ref().and_then(|_| {
                    cluster
                        .raft()
                        .map(|raft| Box::new(raft.membership_control()))
                }),
                apply_wait: cluster.raft().map(|_| Box::default()),
                cluster,
                owner,
                applied,
                clock,
                boot: OnceCell::new(),
                timeout,
                fence_timeout,
                proposals,
                batch_limits,
                max_command_size,
                proposal_latency: Box::default(),
                proposal_queue_latency: Box::default(),
            }),
        }));
        let Log::Replicated(log) = &broker.0.log else {
            unreachable!()
        };
        if let Some(raft) = log.cluster.raft() {
            let inner = Arc::downgrade(&broker.0);
            raft.mesh().register_handler(move |from, body| {
                let inner = inner.clone();
                async move {
                    let inner = inner.upgrade().ok_or(ClusterError::Shutdown)?;
                    Broker(inner).receive_mesh(from, body).await
                }
            })?;
        }
        if security.iter().any(|handle| handle.3.is_some()) {
            broker.start_verdict_resolver();
        }
        tokio::spawn(proposals::run(Arc::downgrade(&broker.0), proposal_rx));
        tokio::spawn(cleanup_connections(
            Arc::downgrade(&broker.0),
            tick,
            cleanup,
            broker.0.shutdown.subscribe(),
        ));
        tokio::spawn(cluster_maintenance(
            Arc::downgrade(&broker.0),
            tick,
            broker.0.shutdown.subscribe(),
        ));
        if matches!(log.cluster, Replica::Database(_)) {
            log.ensure_boot().await?;
        }
        Ok(broker)
    }

    /// Returns the reloadable values currently in effect on this node.
    pub fn reloadable_limits(&self) -> ReloadableLimits {
        self.0.config.load().reloadable_limits()
    }

    /// Apply the limits immediately in standalone mode. In a cluster, commit
    /// changed values to the replicated log and wait for active replicas to apply.
    pub async fn reload_limits(&self, limits: ReloadableLimits) -> Result<(), BrokerError> {
        if let Log::Replicated(log) = &self.0.log {
            if self.reloadable_limits() != limits {
                log.submit(Command::ReloadLimits(limits)).await?;
            }
        } else {
            let mut runtime = self.0.runtime.lock().unwrap();
            runtime.apply_local(Command::ReloadLimits(limits), &self.0.config, None);
            self.schedule_local_expiry(&mut runtime);
        }
        Ok(())
    }

    /// Install a listener's initial ACL, or commit changed bytes after a reload.
    /// Initial registration never overwrites a policy already committed by a peer.
    /// Register each external handle on every node that applies the log. For a
    /// Raft restart pass those handles to [`Self::clustered_with_security`] as
    /// well, so the plugins are available during replay.
    pub async fn register_security(&self, handle: &SecurityHandle) -> Result<(), BrokerError> {
        self.install_external(handle);
        match &self.0.log {
            Log::Local { .. } => {
                self.0
                    .runtime
                    .lock()
                    .unwrap()
                    .local
                    .as_mut()
                    .unwrap()
                    .update_security(Some(handle));
            }
            Log::Replicated(log) => {
                log.security(handle, true).await?;
            }
        }
        Ok(())
    }

    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        info: ConnectionInfo,
    ) -> Result<(), BrokerError> {
        self.record_socket_accept();
        let _socket = self.track_socket();
        self.serve_accepted(stream, info, Instant::now()).await
    }

    /// Serve a stream whose transport handshake already consumed part of the
    /// pre-CONNECT budget. `accepted_at` is the original socket accept time.
    pub async fn serve_accepted<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        info: ConnectionInfo,
        accepted_at: Instant,
    ) -> Result<(), BrokerError> {
        self.serve_accepted_with(stream, info, accepted_at, PeerTransport::default())
            .await
    }

    /// As [`Self::serve_accepted`], with transport details Mosquitto logs.
    pub async fn serve_accepted_with<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut stream: S,
        info: ConnectionInfo,
        accepted_at: Instant,
        transport: PeerTransport<'_>,
    ) -> Result<(), BrokerError> {
        let peer = connection::Address::new(info.peer_addr, transport.address);
        let permit = self.admit(&info, &peer);
        let result = if permit.is_some() {
            let serve = connection::serve(self, &mut stream, info, accepted_at, peer, transport);
            if let Some(db) = self.database() {
                tokio::select! {
                    biased;
                    _ = db.stopped() => Err(ClusterError::Shutdown.into()),
                    result = serve => result,
                }
            } else {
                serve.await
            }
        } else {
            Ok(())
        };
        // TLS and WebSocket transports send their close indication here.
        // A blocked peer must still release its connection slot.
        let close = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
        result?;
        close
            .map_err(std::io::Error::other)?
            .map_err(BrokerError::from)
    }

    /// Pause local MQTT admission without changing replicated state.
    pub fn set_memory_pressure(&self, high: bool) {
        self.0.memory_pressure.store(high, Ordering::Relaxed);
    }

    pub fn memory_pressure(&self) -> bool {
        self.0.memory_pressure.load(Ordering::Relaxed)
    }

    /// Connection notices are reloadable independently of broker-wide protocol rules.
    pub fn set_connection_messages(&self, enabled: bool) {
        self.0.connection_messages.store(enabled, Ordering::Relaxed);
    }

    pub fn connection_messages(&self) -> bool {
        self.0.connection_messages.load(Ordering::Relaxed)
    }

    /// Apply a trusted, statically authorized IoT request.
    pub async fn iot_request(
        &self,
        request: mqx_iot::Request,
    ) -> Result<mqx_iot::Response, BrokerError> {
        self.iot_authorized_request(request, None).await
    }

    /// Apply an authenticated IoT request. The endpoint checks static grants;
    /// any attached policy must also allow the action at the committed index.
    pub async fn iot_authorized_request(
        &self,
        request: mqx_iot::Request,
        policy_target: Option<String>,
    ) -> Result<mqx_iot::Response, BrokerError> {
        let Some((region, account)) = self.0.config.startup().iot.as_ref() else {
            return Ok(crate::iot::unauthorized("AWS IoT scope is not enabled"));
        };
        if request.mqtt || region != &request.region || account != &request.account {
            return Ok(crate::iot::forbidden(
                "Request is outside the configured AWS IoT scope",
            ));
        }
        if mqx_iot::logging::handles(&request.action) {
            return match mqx_iot::logging::Control::parse(&request) {
                Ok(control) => self.iot_logging_request(control, policy_target).await,
                Err(error) => Ok(error),
            };
        }
        if request.action == "TestInvokeAuthorizer" {
            // The body carries device credentials; it must never enter Raft.
            return Ok(crate::iot::invalid(
                "TestInvokeAuthorizer requires the TLS invocation path",
            ));
        }
        let wait = if request.action == "SendDirectMessage" {
            match crate::iot::confirmation_timeout(&request) {
                Ok(seconds) => seconds,
                Err(error) => return Ok(error),
            }
        } else {
            None
        };
        let pending = if let Some(wait) = wait {
            let nonce = request.nonce;
            let (sender, receiver) = oneshot::channel();
            {
                let mut runtime = self.0.runtime.lock().unwrap();
                let std::collections::hash_map::Entry::Vacant(slot) =
                    runtime.iot_confirmations.entry(nonce)
                else {
                    return Ok(mqx_iot::Response::error(
                        500,
                        "InternalFailureException",
                        "Duplicate IoT request identifier",
                    ));
                };
                slot.insert(Some(sender));
            }
            let registration = PendingIotConfirmation {
                runtime: &self.0.runtime,
                nonce,
            };
            Some((registration, receiver, wait))
        } else {
            None
        };
        let Reply::Iot(response) = self
            .submit(Command::Iot(Box::new(request), policy_target))
            .await?
        else {
            unreachable!("IoT command must return its response");
        };
        if (200..300).contains(&response.status)
            && let Some((registration, receiver, wait)) = pending
        {
            return Ok(
                if tokio::time::timeout(wait, receiver)
                    .await
                    .is_ok_and(|result| result.is_ok())
                {
                    crate::iot::direct_response(registration.nonce, true)
                } else {
                    mqx_iot::Response::error(
                        504,
                        "GatewayTimeoutException",
                        "No delivery confirmation",
                    )
                },
            );
        }
        Ok(*response)
    }

    /// Match a local AWS API credential against its attached IoT policies.
    pub fn iot_allows(&self, target: &str, action: &str, resource: &str) -> bool {
        let Some((region, account)) = self.0.config.startup().iot.as_ref() else {
            return false;
        };
        if matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease()) {
            return false;
        }
        self.read_state(|state| {
            state.iot.as_ref().is_some_and(|store| {
                store.accepts_namespace(region, account) && store.allows(target, action, resource)
            })
        })
    }

    /// Only the serving Raft leader (or standalone broker) may send a destination
    /// challenge or external rule action.
    pub fn iot_destination_serving(&self) -> bool {
        !*self.0.shutdown.borrow()
            && self.0.config.startup().iot.is_some()
            && !matches!(&self.0.log, Log::Replicated(log) if
                log.cluster.leader() != Some(log.owner.node) || !log.iot_has_lease())
    }

    pub fn iot_destination(&self, arn: &str) -> Option<mqx_iot::destinations::Snapshot> {
        self.read_iot_egress(|store| store.destination(arn))
    }

    pub fn iot_destination_by_challenge(&self, digest: [u8; 32]) -> Option<String> {
        self.read_iot_egress(|store| store.destination_by_challenge(digest))
    }

    /// `None` means this node no longer serves the head; leave it unacknowledged.
    /// `Some(false)` means the committed head is permanently fenced.
    pub fn iot_dispatch_allowed(&self, id: u64, binding: Option<[u8; 32]>) -> Option<bool> {
        self.read_iot_egress(|store| store.dispatch_allowed(id, binding))
    }

    fn read_iot_egress<T>(&self, read: impl FnOnce(&mqx_iot::Store) -> Option<T>) -> Option<T> {
        let (region, account) = self.0.config.startup().iot.as_ref()?;
        self.read_state(|state| {
            if !self.iot_destination_serving() {
                return None;
            }
            let store = state
                .iot
                .as_deref()
                .filter(|s| s.accepts_namespace(region, account))?;
            read(store)
        })
    }

    /// The server polls this head on the serving leader (or standalone).
    /// Delivery is at least once: an external success can precede a lost ack.
    pub fn iot_pending(&self) -> Option<(u64, mqx_iot::Dispatch)> {
        self.read_iot_egress(|store| store.pending().map(|(id, item)| (id, item.clone())))
    }

    /// Acknowledge the replicated outbox head without dropping a successor.
    pub async fn iot_complete(&self, id: u64) -> Result<(), BrokerError> {
        let (region, account) = self
            .0
            .config
            .startup()
            .iot
            .as_ref()
            .ok_or(BrokerError::IotNamespaceMismatch)?;
        self.submit(Command::IotComplete {
            id,
            region: region.clone(),
            account: account.clone(),
        })
        .await?;
        Ok(())
    }

    /// Resolve a peer certificate that the TLS transport has verified.
    /// CONNECT admission re-checks active status and policies in Raft.
    pub fn iot_certificate_target(&self, der: &[u8]) -> Option<String> {
        self.iot_certificate_target_with_sni(der, false)
    }

    /// Resolve enrollment using SNI observed on the verified TLS session.
    pub fn iot_certificate_target_with_sni(&self, der: &[u8], has_sni: bool) -> Option<String> {
        let (region, account) = self.0.config.startup().iot.as_ref()?;
        let now = self.now().as_secs();
        self.read_state(|state| {
            let store = state.iot.as_ref()?;
            if !store.accepts_namespace(region, account) {
                return None;
            }
            let id = store.active_certificate_id(der, now)?;
            if !has_sni && store.device_requires_sni(id) {
                return None;
            }
            Some(format!("arn:aws:iot:{region}:{account}:cert/{id}"))
        })
    }

    /// Check a trusted WSS device principal before transport upgrade.
    pub fn iot_device_active(&self, target: &str) -> bool {
        let Some((region, account)) = self.0.config.startup().iot.as_ref() else {
            return false;
        };
        if !target.starts_with(&format!("arn:aws:iot:{region}:{account}:cert/")) {
            return false;
        }
        if matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease()) {
            return false;
        }
        let now = self.now().as_secs();
        self.read_state(|state| {
            state.iot.as_ref().is_some_and(|store| {
                store.accepts_namespace(region, account) && store.device_active(target, now)
            })
        })
    }

    /// Check the full local TLS binding against the applied IoT domain configuration.
    pub fn iot_domain_enabled(&self, binding: &mqx_iot::domains::Binding) -> bool {
        let Some((region, account)) = self.0.config.startup().iot.as_ref() else {
            return false;
        };
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return false;
        }
        self.read_state(|state| {
            state.iot.as_ref().is_some_and(|store| {
                store.accepts_namespace(region, account) && store.domain_enabled(binding)
            })
        })
    }

    /// Used only after direct mTLS with the locally pinned JITR trust anchor.
    pub fn iot_jitr_admission(
        &self,
        ca_id: &str,
        der: &[u8],
    ) -> mqx_iot::certificates::jitr::Admission {
        use mqx_iot::certificates::jitr::Admission;
        let Some((region, account)) = self.0.config.startup().iot.as_ref() else {
            return Admission::Denied;
        };
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return Admission::Denied;
        }
        let now = self.now().as_secs();
        self.read_state(|state| {
            state.iot.as_ref().map_or(Admission::Denied, |store| {
                store.jitr_admission(ca_id, der, now, region, account)
            })
        })
    }

    pub async fn iot_jitr(
        &self,
        ca_id: &str,
        der: &[u8],
        domain: Option<&mqx_iot::domains::Binding>,
        provisioning: Option<&mqx_iot::provisioning::Service>,
    ) -> Result<(), BrokerError> {
        self.submit(Command::IotJitr(
            Box::new(mqx_iot::certificates::jitr::Attempt::new(
                ca_id,
                der,
                provisioning,
            )),
            domain.cloned().map(Box::new),
            self.now(),
        ))
        .await?;
        Ok(())
    }

    pub fn iot_jitp_passing_role(
        &self,
        request: &mqx_iot::Request,
    ) -> Result<Option<String>, mqx_iot::Response> {
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return Err(mqx_iot::Response::error(
                503,
                "ServiceUnavailableException",
                "AWS IoT state is unavailable",
            ));
        }
        self.read_state(|state| {
            mqx_iot::provisioning::jitp_passing_role(state.iot.as_deref(), request)
        })
    }

    /// Read settings for a signed UpdateDomainConfiguration request.
    pub fn iot_domain_binding(&self, name: &str) -> Option<mqx_iot::domains::Binding> {
        let (region, account) = self.0.config.startup().iot.as_ref()?;
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return None;
        }
        self.read_state(|state| {
            let store = state.iot.as_ref()?;
            if !store.accepts_namespace(region, account) {
                return None;
            }
            store.domain_binding(name).cloned()
        })
    }

    /// Authorize one role-alias grant for a transport-verified peer certificate.
    pub fn iot_role_alias_grant(
        &self,
        der: &[u8],
        thing: Option<&str>,
        alias: &str,
        has_sni: bool,
    ) -> Option<mqx_iot::role_aliases::Grant> {
        let (region, account) = self.0.config.startup().iot.as_ref()?;
        if *self.0.shutdown.borrow()
            || matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease())
        {
            return None;
        }
        let now = self.now().as_secs();
        self.read_state(|state| {
            state
                .iot
                .as_ref()?
                .role_alias_grant(der, thing, alias, now, region, account, has_sni)
        })
    }

    pub(super) fn iot_delivery_allowed(
        &self,
        lease: &Lease,
        message: &crate::inbox::Message,
    ) -> bool {
        if matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease()) {
            return false;
        }
        let now = self.now();
        self.read_state(|state| state.iot_delivery_allowed(lease, message, now))
    }

    pub(super) fn with_iot_delivery<R>(
        &self,
        lease: &Lease,
        message: &crate::inbox::Message,
        write: impl FnOnce() -> R,
    ) -> Option<R> {
        if matches!(&self.0.log, Log::Replicated(log) if !log.iot_has_lease()) {
            return None;
        }
        let now = self.now();
        // Do not release the state lock between the policy/epoch fence and the
        // first nonblocking transport write. Pending writes recheck on poll.
        self.read_state(|state| state.iot_delivery_allowed(lease, message, now).then(write))
    }

    pub(super) async fn iot_transient_ack(
        &self,
        lease: &Lease,
        nonce: [u8; 16],
    ) -> Result<(), BrokerError> {
        self.submit(Command::IotTransientAck(lease.clone(), nonce))
            .await?;
        Ok(())
    }

    /// Whether this replica has MQTT state that would fence a migration.
    pub fn can_import_persistence(&self) -> bool {
        match &self.0.log {
            Log::Local { .. } => self
                .0
                .runtime
                .lock()
                .unwrap()
                .local
                .as_ref()
                .unwrap()
                .state
                .can_import_persistence(),
            Log::Replicated(log) => log
                .cluster
                .read(|machine| machine.state.can_import_persistence()),
        }
    }

    /// Run once before accepting connections. Cluster imports publish the
    /// image through the replicated log and apply it atomically.
    pub async fn restore_persistence(&self, state: PersistentState) -> Result<bool, BrokerError> {
        if !crate::iot::compatible_namespace(
            state.iot.as_deref(),
            self.0.config.startup().iot.as_ref(),
        ) {
            return Err(BrokerError::IotNamespaceMismatch);
        }
        match &self.0.log {
            Log::Local { .. } => {
                let mut runtime = self.0.runtime.lock().unwrap();
                let restored = runtime
                    .local
                    .as_mut()
                    .unwrap()
                    .state
                    .restore_persistence(state, self.now());
                self.schedule_local_expiry(&mut runtime);
                Ok(restored)
            }
            Log::Replicated(log) => log.import_persistence(state).await,
        }
    }

    /// Subscribe to the standalone broker's autosave-counted mutations.
    pub fn watch_persistence_changes(&self) -> Option<watch::Receiver<u64>> {
        let Log::Local {
            transient_acks,
            watching_changes,
            ..
        } = &self.0.log
        else {
            return None;
        };
        let mut runtime = self.0.runtime.lock().unwrap();
        let local = runtime.local.as_mut()?;
        // An ACK must land either in this initial count or in a subsequent
        // notification. Pair this store/swap with the ACK's increment/load.
        watching_changes.store(true, Ordering::SeqCst);
        local.flush_transient_acks(transient_acks);
        Some(
            local
                .persistence_changed
                .get_or_insert_with(|| watch::Sender::new(local.state.persistence_changes))
                .subscribe(),
        )
    }

    pub(super) fn count_transient_ack(&self, ack: crate::inbox::Ack) {
        if let Log::Local {
            transient_acks,
            watching_changes,
            ..
        } = &self.0.log
            && ack.counts_for_persistence()
        {
            transient_acks.fetch_add(1, Ordering::SeqCst);
            if watching_changes.load(Ordering::SeqCst) {
                let mut runtime = self.0.runtime.lock().unwrap();
                let local = runtime.local.as_mut().unwrap();
                if local
                    .persistence_changed
                    .as_ref()
                    .is_some_and(|sender| sender.receiver_count() != 0)
                {
                    local.flush_transient_acks(transient_acks);
                } else {
                    // A reload can turn off change-based autosave. Keep
                    // recording ACKs without taking this lock every time.
                    local.persistence_changed = None;
                    watching_changes.store(false, Ordering::SeqCst);
                }
            }
        }
    }

    /// Capture standalone state and its autosave change watermark under one lock.
    pub fn persistence_snapshot(&self, shutdown: bool) -> Option<(u64, PersistentState)> {
        let Log::Local { transient_acks, .. } = &self.0.log else {
            return None;
        };
        let mut runtime = self.0.runtime.lock().unwrap();
        let now = self.now();
        let local = runtime.local.as_mut()?;
        local.flush_transient_acks(transient_acks);
        if shutdown {
            let mut effects = Vec::new();
            local.state.flush_shutdown_wills(now, &mut effects);
            runtime.dispatch(effects, &self.0.config.load(), Owner::LOCAL, || None);
        }
        let state = &runtime.local.as_ref().unwrap().state;
        Some((state.persistence_changes, state.persistent_snapshot(now)))
    }

    /// Stop accepting clients and ask existing connections to close.
    pub fn shutdown(&self) {
        self.0.shutdown.send_replace(true);
        if let Log::Local { expiry_changed, .. } = &self.0.log {
            expiry_changed.send_replace(());
        }
    }

    /// Stop replication and release this broker's lease. First call
    /// [`Self::shutdown`] and wait for connection tasks to finish committing.
    pub async fn shutdown_cluster(&self) -> Result<(), BrokerError> {
        let result = match &self.0.log {
            Log::Local { .. } => Ok(()),
            Log::Replicated(log) => log.cluster.shutdown().await.map_err(BrokerError::from),
        };
        self.shutdown();
        result
    }

    /// Control the local Raft membership; standalone brokers have no cluster.
    pub fn cluster_membership(&self) -> Option<mqx_cluster::MembershipControl> {
        match &self.0.log {
            Log::Local { .. } => None,
            Log::Replicated(log) => log.cluster.raft().map(Cluster::membership_control),
        }
    }

    fn database(&self) -> Option<&database::Database> {
        match &self.0.log {
            Log::Replicated(ReplicatedLog {
                cluster: Replica::Database(db),
                ..
            }) => Some(db),
            _ => None,
        }
    }

    /// Node ID, applied journal position and local lease status, for database brokers.
    pub fn database_status(&self) -> Option<(u64, u64, bool)> {
        let Log::Replicated(log) = &self.0.log else {
            return None;
        };
        let db = self.database()?;
        Some((log.owner.node, *log.applied.borrow(), db.serving()))
    }

    /// A failed database session must not continue serving its cached state.
    pub async fn wait_database_failure(&self) {
        match self.database() {
            Some(db) => db.stopped().await,
            None => std::future::pending().await,
        }
    }

    /// Probe local broker progress without waiting for a quorum or routing lease.
    /// The caller sets the deadline for both the runtime and the Raft mailbox.
    pub async fn check_local_liveness(&self) -> bool {
        loop {
            match self.0.runtime.try_lock() {
                Ok(_) => break,
                Err(std::sync::TryLockError::Poisoned(_)) => return false,
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
            // A publish holding the runtime lock is progress, not a failed
            // watchdog check. Yield without blocking an executor thread.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        match &self.0.log {
            Log::Local { .. } => true,
            Log::Replicated(log) => match &log.cluster {
                Replica::Raft(raft) => raft.check_local_liveness().await.is_ok(),
                Replica::Database(db) => db.serving(),
            },
        }
    }

    /// Node IDs reporting storage pressure in this replica's applied state.
    pub fn storage_pressure_nodes(&self) -> Vec<u64> {
        match &self.0.log {
            Log::Local { .. } => Vec::new(),
            Log::Replicated(log) => log
                .cluster
                .read(|machine| machine.state.storage_pressure.iter().copied().collect()),
        }
    }

    // net.c: net__socket_accept checks accepted sockets, before MQTT CONNECT.
    fn admit(&self, info: &ConnectionInfo, peer: &connection::Address) -> Option<Permit<'_>> {
        if *self.0.shutdown.borrow() {
            return None;
        }
        let mut runtime = self.0.runtime.lock().unwrap();
        let key = Arc::as_ptr(&info.listener) as usize;
        let listener_limit = info.listener.max_connections;
        let global_limit = self.0.config.startup().global_max_connections;
        if (global_limit != 0 && runtime.connections >= global_limit)
            || (listener_limit != 0
                && runtime.listeners.get(&key).copied().unwrap_or(0) >= listener_limit)
        {
            if self.connection_messages() {
                // net.c: net__socket_accept logs the address only, as a notice.
                tracing::info!(
                    target: "mqx::notice",
                    "Client connection from {} denied: max_connections exceeded.",
                    peer.host.as_deref().unwrap_or("unknown")
                );
            }
            return None;
        }
        runtime.connections += 1;
        let listener = (listener_limit != 0).then_some(key);
        if let Some(key) = listener {
            *runtime.listeners.entry(key).or_default() += 1;
        }
        Some(Permit {
            inner: &self.0,
            listener: listener.map(|_| info.listener.clone()),
            security: info.listener.security.0.id,
        })
    }

    pub(super) async fn claim(
        &self,
        security: &SecurityHandle,
        mut claim: Claim,
        peer_address: Option<Arc<str>>,
    ) -> Result<ClaimResult, BrokerError> {
        self.install_external(security);
        {
            let mut runtime = self.0.runtime.lock().unwrap();
            if !runtime.queue_expiry_running {
                runtime.queue_expiry_running = true;
                tokio::spawn(expire_live_queues(
                    Arc::downgrade(&self.0),
                    self.0.shutdown.subscribe(),
                ));
            }
        }
        let transient = claim.local_inbox();
        let receive_maximum = claim
            .v5
            .as_ref()
            .map(|v5| v5.outgoing_maximum(self.0.config.startup()));
        match &self.0.log {
            Log::Local { .. } => {
                claim.publisher.security = security.0.id;
                claim.verdicts = self.resolve_claim(&claim).await;
                let mut runtime = self.0.runtime.lock().unwrap();
                if claim.internal_bridge.is_none() && self.memory_pressure() {
                    return Ok(ClaimResult::Full);
                }
                claim.now = self.now();
                if runtime.local.as_ref().unwrap().state.expiry_due(claim.now) {
                    runtime.apply_local(Command::Expire(claim.now), &self.0.config, None);
                }
                let reply = runtime.apply_local(
                    Command::Claim {
                        owner: Owner::LOCAL,
                        token: [0; 16],
                        request: claim,
                    },
                    &self.0.config,
                    Some(security),
                );
                let (lease, present) = match reply {
                    Reply::Claimed { lease, present } => (lease, present),
                    Reply::Full => return Ok(ClaimResult::Full),
                    Reply::StoragePressure => return Ok(ClaimResult::StoragePressure),
                    Reply::Stale => return Ok(ClaimResult::Stale),
                    Reply::Unauthorized | Reply::DynamicSecurityChanged => {
                        return Ok(ClaimResult::Unauthorized);
                    }
                    _ => unreachable!(),
                };
                let live = Arc::new(Live::new(
                    lease,
                    transient,
                    receive_maximum,
                    peer_address.clone(),
                ));
                runtime.live.insert(live.lease.epoch, live.clone());
                self.schedule_local_expiry(&mut runtime);
                Ok(ClaimResult::Accepted(live, present))
            }
            Log::Replicated(log) => {
                // Registration can include a full quorum submission and peer
                // fence. Its state is needed at CONNECT, not for the socket lifetime.
                Box::pin(log.ensure_boot()).await?;
                claim.publisher.security = Box::pin(log.security(security, false)).await?;
                claim.verdicts = self.resolve_claim(&claim).await;
                // Registration and resume ACLs can outlast the last RSS sample.
                // Refuse locally before allocating a pending claim or submitting it.
                if claim.internal_bridge.is_none() && self.memory_pressure() {
                    return Ok(ClaimResult::Full);
                }
                claim.now = self.now();
                let token = new_token()?;
                {
                    let mut runtime = self.0.runtime.lock().unwrap();
                    runtime.pending.insert(
                        token,
                        Pending {
                            transient,
                            client_id: claim.publisher.id.clone(),
                            bridge: claim.internal_bridge.is_some(),
                            receive_maximum,
                            peer_address: peer_address.clone(),
                            live: None,
                        },
                    );
                }
                let mut pending = PendingClaim {
                    broker: self,
                    token,
                    finished: false,
                };
                let retry = (self.0.config.startup().global_max_clients != 0
                    && claim.internal_bridge.is_none())
                .then(|| claim.clone());
                let proposal = |request| BatchEntry::Claim {
                    owner: log.owner,
                    token,
                    request: Box::new(request),
                };
                let mut reply = log.propose_one(proposal(claim), false).await?;
                if reply == Reply::Full
                    && let Some(mut request) = retry
                    && log.wait_for_session_capacity(&request.publisher.id).await
                {
                    request.verdicts = self.resolve_claim(&request).await;
                    if self.memory_pressure() {
                        return Ok(ClaimResult::Full);
                    }
                    request.now = self.now();
                    reply = log.propose_one(proposal(request), false).await?;
                }
                let (lease, present) = match reply {
                    Reply::Claimed { lease, present } => (lease, present),
                    Reply::Full => {
                        pending.take();
                        return Ok(ClaimResult::Full);
                    }
                    Reply::StoragePressure => {
                        pending.take();
                        return Ok(ClaimResult::StoragePressure);
                    }
                    Reply::Unauthorized | Reply::DynamicSecurityChanged => {
                        pending.take();
                        return Ok(ClaimResult::Unauthorized);
                    }
                    Reply::Stale => {
                        pending.take();
                        return Ok(ClaimResult::Stale);
                    }
                    _ => unreachable!(),
                };
                // In the normal case local apply attached the transport before
                // dispatching any later traffic. Snapshot installation does not
                // replay attachments; reconcile that case against current state.
                let live = log.cluster.read(|machine| {
                    let mut runtime = self.0.runtime.lock().unwrap();
                    let pending = runtime.remove_pending(token).unwrap();
                    pending.live.or_else(|| {
                        if !machine.state.owns(log.owner, &lease) {
                            return None;
                        }
                        let live = Arc::new(Live::new(
                            lease,
                            transient,
                            receive_maximum,
                            peer_address.clone(),
                        ));
                        if machine.state.has_reserved_outbound(&live.lease) {
                            live.interrupt_outbound();
                        }
                        runtime.clear_disconnect(live.lease.epoch);
                        runtime.live.insert(live.lease.epoch, live.clone());
                        Some(live)
                    })
                });
                pending.finished = true;
                Ok(live.map_or(ClaimResult::Stale, |live| {
                    ClaimResult::Accepted(live, present)
                }))
            }
        }
    }

    pub(super) fn is_clustered(&self) -> bool {
        matches!(self.0.log, Log::Replicated(_))
    }

    pub(super) fn now(&self) -> Duration {
        match &self.0.log {
            Log::Local {
                started,
                wall_origin,
                ..
            } => wall_origin.saturating_add(started.elapsed()),
            Log::Replicated(log) => log.clock_now().unwrap_or_else(wall_now),
        }
    }

    pub(super) async fn act(
        &self,
        live: &Live,
        operation: Operation,
    ) -> Result<Reply, BrokerError> {
        let verdicts = self.resolve_operation(&live.lease, &operation).await;
        if verdicts.is_empty() && matches!(&self.0.log, Log::Local { .. }) {
            return self
                .submit(Command::Act(live.lease.clone(), operation))
                .await;
        }
        let entry = BatchEntry::Act(Mutations {
            lease: live.lease.clone(),
            operations: if verdicts.is_empty() {
                vec![operation]
            } else {
                vec![Operation::Authorize(verdicts), operation]
            },
        });
        match &self.0.log {
            Log::Local { .. } => {
                let Reply::Batched(mut entries) = self.submit(Command::Batch(vec![entry])).await?
                else {
                    unreachable!("authorized batch did not return its replies")
                };
                Ok(entries.pop().unwrap().pop().unwrap())
            }
            Log::Replicated(log) => log.propose_one(entry, live.inbox.is_some()).await,
        }
    }

    pub(super) fn emitted_ack_head(&self, live: &Live, id: PacketId, mount_len: usize) -> bool {
        self.emitted_acks(live, &[id], mount_len) == 1
    }

    fn emitted_acks(&self, live: &Live, ids: &[PacketId], mount_len: usize) -> usize {
        let Log::Replicated(log) = &self.0.log else {
            return 0;
        };
        // Apply dispatches the corresponding reservations under the same
        // state lock. With the wire idle, a reserved packet not still in the
        // outbox has already been written (unless the listener stripped its
        // whole topic). Count all outbox packets conservatively: some, such
        // as QoS 0, need not occupy a slot in the reserved prefix.
        log.cluster.read(|machine| {
            let outbox = live.outbox.lock().unwrap();
            if outbox.interrupted {
                return 0;
            }
            machine
                .state
                .emitted_ack_prefix(&live.lease, ids, outbox.packets.len(), mount_len)
        })
    }

    pub(super) async fn ack_prefix(
        &self,
        live: &Live,
        ids: &[PacketId],
        mount_len: usize,
    ) -> Result<Option<(usize, Reply)>, BrokerError> {
        let Log::Replicated(log) = &self.0.log else {
            return Ok(None);
        };
        let count = self.emitted_acks(live, ids, mount_len);
        if count < 2 {
            return Ok(None);
        }
        let operations = ids[..count]
            .iter()
            .map(|&id| Operation::Ack(id, crate::inbox::Ack::Acknowledged))
            .collect();
        // Each ACK still applies in order under the lease, with one durable
        // commit. The apply loop stops at the first protocol error or takeover.
        let mut replies = log.propose(live, operations).await?;
        let applied = replies.len();
        let reply = replies.pop().expect("nonempty ACK prefix");
        Ok(Some((applied, reply)))
    }

    fn receive_operation(
        &self,
        publication: Publication,
        admitted: bool,
        birth: bool,
    ) -> Result<Operation, BrokerError> {
        if let Some(scope) = &self.0.config.startup().iot
            && crate::iot::service_thing(&publication.packet.topic).is_some()
        {
            let scope = Box::new(crate::iot::MqttScope::new(scope)?);
            return Ok(Operation::IotReceive(publication, admitted, scope));
        }
        Ok(Operation::receive(publication, admitted, birth))
    }

    pub(super) async fn forward_admitted(
        &self,
        live: &Live,
        message: Arc<crate::inbox::Message>,
        now: Duration,
    ) -> Result<Reply, BrokerError> {
        let operation = if let Some(scope) = &self.0.config.startup().iot
            && crate::iot::service_thing(&message.topic).is_some()
        {
            Operation::IotForward(message, now, Box::new(crate::iot::MqttScope::new(scope)?))
        } else {
            Operation::Forward(message, now)
        };
        self.act(live, operation).await
    }

    pub(super) async fn receive(
        &self,
        live: &Live,
        publication: Publication,
        birth: bool,
    ) -> Result<Reply, BrokerError> {
        self.0.traffic.add(
            Metric::PayloadReceived,
            publication.packet.payload.len() as i64,
        );
        if publication.packet.topic.starts_with(crate::control::PREFIX) {
            return self.receive_control(live, publication).await;
        }
        let admitted_local = publication.packet.qos == QoS::AtLeastOnce
            && live
                .inbox
                .as_ref()
                .is_some_and(|inbox| inbox.lock().unwrap().simple_qos1());
        if !birth
            && let Log::Replicated(log) = &self.0.log
            && let Some((index, route)) = log.plan(live, &publication, admitted_local)
        {
            return self
                .forward_fast(log, live, index, route, publication)
                .await;
        }
        self.act(
            live,
            self.receive_operation(publication, admitted_local, birth)?,
        )
        .await
    }

    // Only a publisher with no possible self-delivery may aggregate PUBACKs:
    // Mosquitto can deliver a self-publication before its corresponding ACK.
    pub(super) fn can_pipeline(&self, live: &Live) -> bool {
        let publisher_only = match &self.0.log {
            Log::Local { .. } => {
                if self.0.external_enabled.load(Ordering::Acquire) {
                    return false;
                }
                let runtime = self.0.runtime.lock().unwrap();
                runtime
                    .local
                    .as_ref()
                    .unwrap()
                    .state
                    .publisher_only(&live.lease)
            }
            Log::Replicated(log) => log
                .cluster
                .read(|machine| machine.state.publisher_only(&live.lease)),
        };
        publisher_only
            && live.inbox.as_ref().map_or_else(
                || live.outbox.lock().unwrap().packets.is_empty(),
                |inbox| {
                    let inbox = inbox.lock().unwrap();
                    inbox.simple_qos1() && !inbox.has_outbound(self.0.config.startup())
                },
            )
    }

    pub(super) async fn receive_many(
        &self,
        live: &Live,
        publications: Vec<Publication>,
        sparkplug_aware: bool,
    ) -> Result<Vec<Reply>, BrokerError> {
        let Log::Replicated(log) = &self.0.log else {
            return self
                .receive_many_local(live, publications, sparkplug_aware)
                .await;
        };
        let mut responses = Vec::with_capacity(publications.len());
        let mut durable = Vec::new();
        let mut fast = None;
        for publication in publications {
            self.0.traffic.add(
                Metric::PayloadReceived,
                publication.packet.payload.len() as i64,
            );
            if publication.packet.topic.starts_with(crate::control::PREFIX) {
                if log.flush_fast(live, &mut fast, &mut responses).await? {
                    return Ok(responses);
                }
                if !durable.is_empty() {
                    responses.extend(log.propose(live, std::mem::take(&mut durable)).await?);
                    if matches!(
                        responses.last(),
                        Some(Reply::Stale | Reply::ProtocolError | Reply::ExternalAclError)
                    ) {
                        return Ok(responses);
                    }
                }
                let reply = self.receive_control(live, publication).await?;
                let stop = matches!(
                    reply,
                    Reply::Stale | Reply::ProtocolError | Reply::ExternalAclError
                ) || live.taken.load(Ordering::Acquire);
                responses.push(reply);
                if stop {
                    return Ok(responses);
                }
                continue;
            }
            let local = publication.packet.qos == QoS::AtLeastOnce && live.inbox.is_some();
            let birth = sparkplug_aware && publication.sparkplug_birth();
            let mut plan = if birth {
                None
            } else {
                log.plan(live, &publication, local)
            };
            if plan.is_some() && !durable.is_empty() {
                responses.extend(log.propose(live, std::mem::take(&mut durable)).await?);
                if matches!(
                    responses.last(),
                    Some(Reply::Stale | Reply::ProtocolError | Reply::ExternalAclError)
                ) {
                    return Ok(responses);
                }
                // Re-read after a durable predecessor. In particular, the
                // mesh fence must include its committed retained delivery.
                plan = log.plan(live, &publication, local);
            }
            if let Some((index, route)) = plan {
                if let Some(node) = route.sole_peer(log.owner.node) {
                    let reason = Reply::PublishReason(route.reason());
                    let body = ReplicatedLog::encode_mesh_request(&fast::Request::Publish(
                        fast::Publication {
                            index,
                            epoch: live.lease.epoch,
                            sequence: live.sequence.fetch_add(1, Ordering::Relaxed),
                            message: publication.into_message(route.source),
                            targets: route.targets.into_values().next().unwrap(),
                        },
                    ));
                    if log
                        .queue_fast(live, node, body, reason, &mut fast, &mut responses)
                        .await?
                    {
                        return Ok(responses);
                    }
                    continue;
                }
                if log.flush_fast(live, &mut fast, &mut responses).await? {
                    return Ok(responses);
                }
                responses.push(
                    self.forward_fast(log, live, index, route, publication)
                        .await?,
                );
                if matches!(responses.last(), Some(Reply::Stale)) {
                    return Ok(responses);
                }
            } else {
                if log.flush_fast(live, &mut fast, &mut responses).await? {
                    return Ok(responses);
                }
                durable.push(self.receive_operation(publication, local, birth)?);
            }
        }
        if log.flush_fast(live, &mut fast, &mut responses).await? {
            return Ok(responses);
        }
        if !durable.is_empty() {
            responses.extend(log.propose(live, durable).await?);
        }
        Ok(responses)
    }

    async fn receive_many_local(
        &self,
        live: &Live,
        publications: Vec<Publication>,
        sparkplug_aware: bool,
    ) -> Result<Vec<Reply>, BrokerError> {
        let mut replies = Vec::with_capacity(publications.len());
        let mut backlogged = None;
        let mut publications = publications.into_iter().peekable();
        let ordinary = |publication: &Publication| {
            !publication.packet.topic.starts_with(crate::control::PREFIX)
        };
        while let Some(publication) = publications.next() {
            if ordinary(&publication) {
                let mut runtime = self.0.runtime.lock().unwrap();
                // Registration can race the connection's pipeline check.
                // Don't bypass external authorization if it is now enabled.
                if !self.0.external_enabled.load(Ordering::Acquire) {
                    let old_expiry = runtime.local.as_ref().unwrap().state.next_expiry();
                    runtime.local.as_mut().unwrap().backlogged_recipient = None;
                    let run = std::iter::once(publication)
                        .chain(std::iter::from_fn(|| publications.next_if(ordinary)));
                    let mut stop = false;
                    for publication in run {
                        self.0.traffic.add(
                            Metric::PayloadReceived,
                            publication.packet.payload.len() as i64,
                        );
                        // can_pipeline checked the transport's incoming
                        // handshake state. No one else can modify it.
                        let admitted =
                            publication.packet.qos == QoS::AtLeastOnce && live.inbox.is_some();
                        let birth = sparkplug_aware && publication.sparkplug_birth();
                        let operation = self.receive_operation(publication, admitted, birth)?;
                        let reply = runtime.apply_local(
                            Command::Act(live.lease.clone(), operation),
                            &self.0.config,
                            None,
                        );
                        stop = matches!(
                            reply,
                            Reply::Stale | Reply::ProtocolError | Reply::ExternalAclError
                        );
                        replies.push(reply);
                        if stop {
                            break;
                        }
                    }
                    if old_expiry != runtime.local.as_ref().unwrap().state.next_expiry() {
                        self.schedule_local_expiry(&mut runtime);
                    }
                    if let Some(epoch) = runtime.local.as_mut().unwrap().backlogged_recipient.take()
                    {
                        backlogged = runtime.live.get(&epoch).cloned();
                    }
                    if stop {
                        break;
                    }
                    continue;
                }
            }
            let birth = sparkplug_aware && publication.sparkplug_birth();
            let reply = self.receive(live, publication, birth).await?;
            let stop = matches!(
                reply,
                Reply::Stale | Reply::ProtocolError | Reply::ExternalAclError
            ) || live.taken.load(Ordering::Acquire);
            replies.push(reply);
            if stop {
                break;
            }
        }
        if let Some(recipient) = backlogged {
            recipient.yield_to_recipient().await;
        }
        Ok(replies)
    }

    async fn forward_fast(
        &self,
        log: &ReplicatedLog,
        live: &Live,
        index: u64,
        route: fast::Route,
        publication: Publication,
    ) -> Result<Reply, BrokerError> {
        if live.taken.load(Ordering::Acquire) {
            return Ok(Reply::Stale);
        }
        let reason = route.reason();
        if !route.targets.is_empty() {
            self.route_fast(log, live, index, route, publication).await;
        }
        Ok(if live.taken.load(Ordering::Acquire) {
            Reply::Stale
        } else {
            Reply::PublishReason(reason)
        })
    }

    async fn route_fast(
        &self,
        log: &ReplicatedLog,
        live: &Live,
        index: u64,
        mut route: fast::Route,
        publication: Publication,
    ) {
        let sequence = live.sequence.fetch_add(1, Ordering::Relaxed);
        let message = publication.into_message(route.source);
        let make = |targets| fast::Publication {
            index,
            epoch: live.lease.epoch,
            sequence,
            message: message.clone(),
            targets,
        };
        if let Some(targets) = route.targets.remove(&log.owner.node) {
            self.deliver_owned_fast(log, log.owner.node, make(targets));
        }
        // The mesh already queues calls per peer and runs their handlers FIFO.
        // Wait for this publisher's recipients, not unrelated publishers' RTTs.
        let send = |(node, targets)| {
            let request = fast::Request::Publish(make(targets));
            async move {
                if let Err(error) = log.request(node, &request).await {
                    // Never replay an uncertain transient delivery.
                    tracing::debug!(%error, node, "transient mesh delivery was not confirmed");
                }
            }
        };
        if route.targets.len() <= 1 {
            if let Some(peer) = route.targets.into_iter().next() {
                send(peer).await;
            }
        } else {
            stream::iter(route.targets)
                .for_each_concurrent(8, send)
                .await;
        }
    }

    async fn receive_mesh(&self, from: u64, body: Bytes) -> Result<Bytes, ClusterError> {
        let Log::Replicated(log) = &self.0.log else {
            unreachable!()
        };
        let request: fast::Request = rmp_serde::from_slice(&body)
            .map_err(|error| ClusterError::MeshHandler(error.to_string()))?;
        match request {
            fast::Request::Fence(index) => log.wait_applied(index).await?,
            fast::Request::Publish(publication) => {
                // Any earlier retained publish or QoS 2 release from this
                // sender is already enqueued here before this direct delivery.
                log.wait_applied(publication.index).await?;
                self.deliver_owned_fast(log, from, publication);
            }
            fast::Request::SysSample => {
                return rmp_serde::to_vec(&self.sample_node(log.owner))
                    .map(Bytes::from)
                    .map_err(|error| ClusterError::MeshHandler(error.to_string()));
            }
        }
        Ok(Bytes::new())
    }

    fn deliver_owned_fast(&self, log: &ReplicatedLog, from: u64, publication: fast::Publication) {
        log.cluster.read(|machine| {
            if machine
                .state
                .owns_peer(from, &publication.message.source.id, publication.epoch)
            {
                self.deliver_fast(publication);
            }
        });
    }

    fn deliver_fast(&self, publication: fast::Publication) {
        let mut runtime = self.0.runtime.lock().unwrap();
        let config = self.0.config.load();
        // database.c: db__message_insert_outgoing reads the destination's setting.
        for (epoch, packet) in publication.deliveries(!config.allow_duplicate_messages) {
            runtime.deliver(epoch, packet, &config);
        }
    }

    pub(super) async fn next_outbound(&self, live: &Live) -> Result<Option<Outbound>, BrokerError> {
        if self.0.config.startup().iot.is_some()
            && let Some(packet) = live.pop_reserved()?
        {
            return Ok(Some(packet));
        }
        if let Some(inbox) = &live.inbox {
            let mut inbox = inbox.lock().unwrap();
            let now = self.now();
            inbox.expire_before_qos0(now);
            return Ok(inbox.next_outbound(self.0.config.startup(), now));
        }
        if let Log::Replicated(log) = &self.0.log {
            let mut batch = true;
            loop {
                if let Some(packet) = live.pop_reserved()? {
                    return Ok(Some(packet));
                }
                let Some(operation) = log.cluster.read(|machine| {
                    machine
                        .state
                        .outbound_reservation(&live.lease, batch, || self.now())
                }) else {
                    // A later committed delivery wakes the transport on apply.
                    return Ok(None);
                };
                // Advance the replicated cursor before sending. The owning
                // replica already has the payload; the reply only names the
                // outcome, even when the reservation covers several packets.
                let planned_prefix = matches!(operation, Operation::ReserveOutboundPrefix(_));
                let reply = self.act(live, operation).await?;
                match reply {
                    Reply::NoChange if planned_prefix => {
                        // A concurrent commit moved the cursor or changed the
                        // observed head. Drain its effects first, then fall
                        // back to the normal single reservation, never spin.
                        batch = false;
                    }
                    Reply::OutboundReserved | Reply::NoChange => {
                        let packet = live.pop_reserved()?;
                        if packet.is_none()
                            && reply == Reply::OutboundReserved
                            && !live.taken.load(Ordering::Acquire)
                        {
                            return Err(ClusterError::WriteUncertain(
                                "outbound reservation applied without a local packet".into(),
                            )
                            .into());
                        }
                        return Ok(packet);
                    }
                    Reply::Stale => return Ok(None),
                    _ => unreachable!(),
                }
            }
        }
        match self.act(live, Operation::NextOutbound(self.now())).await? {
            Reply::Outbound(outbound) => Ok(outbound),
            Reply::Stale => Ok(None),
            _ => unreachable!(),
        }
    }

    async fn submit(&self, command: Command) -> Result<Reply, BrokerError> {
        match &self.0.log {
            Log::Local { .. } => {
                let mut runtime = self.0.runtime.lock().unwrap();
                let old = runtime.local.as_ref().unwrap().state.next_expiry();
                let reply = runtime.apply_local(command, &self.0.config, None);
                if old != runtime.local.as_ref().unwrap().state.next_expiry() {
                    self.schedule_local_expiry(&mut runtime);
                }
                Ok(reply)
            }
            Log::Replicated(log) => match command {
                Command::Act(lease, operation) => {
                    log.propose_one(
                        BatchEntry::Act(Mutations {
                            lease,
                            operations: vec![operation],
                        }),
                        true,
                    )
                    .await
                }
                // Only control operations bypass the normal proposal queue.
                command => Box::pin(log.submit(command)).await,
            },
        }
    }

    pub(super) async fn iot_connect_failed(
        &self,
        id: Arc<str>,
        target: Arc<str>,
        event: LifecycleConnect,
    ) -> Result<(), BrokerError> {
        self.submit(Command::IotConnectFailed {
            id,
            target,
            event: Box::new(event),
            now: self.now(),
        })
        .await?;
        Ok(())
    }

    pub(super) async fn detach(
        &self,
        lease: Lease,
        graceful: bool,
        expiry: Option<u32>,
    ) -> Result<(), BrokerError> {
        self.detach_with_lifecycle(lease, graceful, expiry, None)
            .await
    }

    pub(super) async fn detach_with_lifecycle(
        &self,
        lease: Lease,
        graceful: bool,
        expiry: Option<u32>,
        lifecycle: Option<LifecycleEnd>,
    ) -> Result<(), BrokerError> {
        match &self.0.log {
            Log::Local { .. } => {
                self.detach_local(lease, graceful, expiry, lifecycle);
                Ok(())
            }
            Log::Replicated(log) => {
                let epoch = lease.epoch;
                let disconnect = Disconnect {
                    lease,
                    graceful,
                    expiry,
                    now: self.now(),
                    lifecycle,
                    from_snapshot: false,
                };
                let running = log.cluster.running();
                {
                    let mut runtime = self.0.runtime.lock().unwrap();
                    if runtime.remove_live(epoch).is_none() || !running {
                        return Ok(());
                    }
                    runtime.disconnecting.insert(epoch, disconnect.clone());
                }
                let mut attempt = DisconnectAttempt {
                    broker: self,
                    epoch,
                    done: false,
                };
                self.disconnect(disconnect).await?;
                attempt.done = true;
                Ok(())
            }
        }
    }

    pub(super) fn detach_cancelled(&self, lease: Lease, graceful: bool, expiry: Option<u32>) {
        if let Log::Local { .. } = self.0.log {
            self.detach_local(lease, graceful, expiry, None);
        } else {
            let mut runtime = self.0.runtime.lock().unwrap();
            if runtime.remove_live(lease.epoch).is_some() {
                runtime.queue_disconnect(lease, graceful, expiry, self.now(), false);
            }
        }
    }

    async fn disconnect(&self, disconnect: Disconnect) -> Result<(), BrokerError> {
        let Disconnect {
            lease,
            graceful,
            expiry,
            now,
            lifecycle,
            ..
        } = disconnect;
        self.submit(Command::Act(
            lease,
            lifecycle_disconnect_operation(graceful, now, expiry, lifecycle),
        ))
        .await?;
        Ok(())
    }

    fn detach_local(
        &self,
        lease: Lease,
        graceful: bool,
        expiry: Option<u32>,
        lifecycle: Option<LifecycleEnd>,
    ) {
        let mut runtime = self.0.runtime.lock().unwrap();
        if runtime.remove_live(lease.epoch).is_none() {
            return;
        }
        runtime.apply_local(
            Command::Act(
                lease,
                lifecycle_disconnect_operation(graceful, self.now(), expiry, lifecycle),
            ),
            &self.0.config,
            None,
        );
        self.schedule_local_expiry(&mut runtime);
    }

    fn schedule_local_expiry(&self, runtime: &mut Runtime) {
        let Log::Local { expiry_changed, .. } = &self.0.log else {
            unreachable!()
        };
        let local = runtime.local.as_mut().unwrap();
        if local.state.next_expiry().is_some() {
            if local.expiry_running {
                expiry_changed.send_replace(());
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                local.expiry_running = true;
                handle.spawn(expire_local(
                    Arc::downgrade(&self.0),
                    expiry_changed.subscribe(),
                ));
            }
        }
    }
}

impl ReplicatedLog {
    fn iot_has_lease(&self) -> bool {
        self.iot_membership
            .as_ref()
            .is_some_and(|membership| membership.lease_valid_until().is_some())
    }

    fn clock_anchor(&self) -> Option<ClockAnchor> {
        *self.clock.borrow()
    }

    fn clock_now(&self) -> Option<Duration> {
        self.clock_anchor().map(ClockAnchor::now)
    }

    async fn wait_clock(&self) -> Result<ClockAnchor, ClusterError> {
        if let Some(anchor) = self.clock_anchor() {
            return Ok(anchor);
        }
        let mut clock = self.clock.clone();
        let anchor = tokio::time::timeout(self.timeout, clock.wait_for(Option::is_some))
            .await
            .map_err(|_| ClusterError::Deadline)?
            .map_err(|_| ClusterError::Shutdown)?;
        Ok(anchor.expect("waited for an applied clock anchor"))
    }

    async fn tick_clock(&self) -> Result<(), ClusterError> {
        if self.cluster.leader() != Some(self.owner.node) {
            return Ok(());
        }
        let tick = self.cluster.read(|machine| {
            let anchor = *machine.clock.borrow();
            let elapsed = anchor.map_or(Duration::ZERO, |anchor| anchor.at.elapsed());
            let previous = machine.state.clock;
            if previous.is_some()
                && elapsed < CLOCK_REFRESH
                && machine.state.next_expiry().is_none()
            {
                return None;
            }
            let now = steer_clock(previous, elapsed, wall_now());
            (previous.is_none()
                || previous.is_some_and(|clock| {
                    now > clock && (elapsed >= CLOCK_REFRESH || machine.state.expiry_due(now))
                }))
            .then_some(Command::AdvanceClock { previous, now })
        });
        if let Some(tick) = tick {
            // Never forward a precomputed tick to a successor. If an earlier
            // tick (including bootstrap) is still replaying, the predecessor
            // check rejects this candidate when it reaches the state machine.
            self.cluster.submit_if_leader(tick).await?;
        }
        Ok(())
    }

    async fn wait_for_session_capacity(&self, client: &str) -> bool {
        let mut applied = self.applied.clone();
        let check = || {
            self.cluster.read(|machine| {
                (
                    machine.state.has_capacity_for(client),
                    self.clock_now().is_some_and(|now| {
                        machine
                            .state
                            .next_session_expiry()
                            .is_some_and(|at| at <= now)
                    }),
                )
            })
        };
        // A Full claim can race maintenance. Only a leader computes a tick;
        // a follower waits for the already-due maintenance instead of sending time.
        tokio::time::timeout(self.timeout, async {
            drop(applied.borrow_and_update());
            let (has_capacity, due) = check();
            if has_capacity || !due {
                return has_capacity;
            }
            if let Err(error) = self.tick_clock().await {
                tracing::debug!(%error, "session-expiry tick did not complete");
            }
            loop {
                let (has_capacity, due) = check();
                if has_capacity || !due {
                    return has_capacity;
                }
                if applied.changed().await.is_err() {
                    return false;
                }
            }
        })
        .await
        .unwrap_or(false)
    }

    fn plan(
        &self,
        live: &Live,
        publication: &Publication,
        admitted_local: bool,
    ) -> Option<(u64, fast::Route)> {
        // PostgreSQL brokers have no mesh. Even transient QoS 0 must appear
        // in database order with subscriptions, ACL changes and takeovers.
        self.cluster.raft()?.leader()?;
        self.cluster.read(|machine| {
            machine
                .state
                .fast_route(
                    self.owner,
                    &live.lease,
                    &publication.packet,
                    admitted_local,
                    publication.now,
                )
                .map(|route| (machine.state.applied, route))
        })
    }

    async fn propose(
        &self,
        live: &Live,
        operations: Vec<Operation>,
    ) -> Result<Vec<Reply>, ClusterError> {
        self.enqueue(
            BatchEntry::Act(Mutations {
                lease: live.lease.clone(),
                operations,
            }),
            live.inbox.is_some(),
        )
        .await
    }

    async fn propose_one(
        &self,
        entry: BatchEntry,
        local_inbox: bool,
    ) -> Result<Reply, BrokerError> {
        Ok(self
            .enqueue(entry, local_inbox)
            .await?
            .pop()
            .expect("single proposal reply"))
    }

    async fn enqueue(
        &self,
        entry: BatchEntry,
        local_inbox: bool,
    ) -> Result<Vec<Reply>, ClusterError> {
        let (result, replies) = oneshot::channel();
        self.proposals
            .send(proposals::Proposal {
                queued_at: Instant::now(),
                entry,
                result,
                local_inbox,
            })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        replies.await.map_err(|_| ClusterError::Shutdown)?
    }

    async fn import_persistence(&self, image: PersistentState) -> Result<bool, BrokerError> {
        let size = self.max_command_size.saturating_sub(128);
        if size == 0 {
            return Err(ClusterError::InvalidConfig(
                "command budget is too small for migration".into(),
            )
            .into());
        }
        let image = tokio::task::spawn_blocking(move || {
            rmp_serde::to_vec(&image)
                .map(Bytes::from)
                .map_err(std::io::Error::other)
        })
        .await
        .map_err(std::io::Error::other)??;
        for offset in (0..image.len()).step_by(size) {
            let end = (offset + size).min(image.len());
            let now = self.wait_clock().await?.now();
            let finish = (end == image.len()).then_some(now);
            match self
                .submit(Command::ImportPersistence {
                    offset,
                    bytes: image.slice(offset..end),
                    finish,
                    now,
                })
                .await?
            {
                Reply::PersistenceStaged => {}
                Reply::PersistenceImported => return Ok(true),
                Reply::NoChange => return Ok(false),
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid replicated persistence import",
                    )
                    .into());
                }
            }
        }
        unreachable!("an encoded image always includes a MessagePack header")
    }

    fn needs_fence(command: &Command) -> bool {
        match command {
            Command::SetAcl { .. }
            | Command::InitDynamicSecurity(_)
            | Command::ReloadLimits(_)
            | Command::StoragePressure { .. }
            | Command::Iot(..)
            | Command::IotLogging(..)
            | Command::IotProvisionAdmin(..)
            | Command::IotProvisionDevice(..)
            | Command::IotJitr(..)
            | Command::IotAuthorizerPublish(..)
            | Command::ImportPersistence {
                finish: Some(_), ..
            } => true,
            Command::Act(_, operation) => operation.needs_fence(),
            Command::Batch(batch) => batch.iter().any(BatchEntry::needs_fence),
            _ => false,
        }
    }

    async fn submit(&self, command: Command) -> Result<Reply, BrokerError> {
        let fence = Self::needs_fence(&command);
        // Cluster::submit follows definitive redirects, but never retries an
        // ambiguous write. Propagation closes the MQTT connection on uncertainty.
        let started = Instant::now();
        let applied = if matches!(&command, Command::IotLogging(_, Some(_), _)) {
            // The prior local binding check must never survive a redirect.
            match self.cluster.submit_if_leader(command).await {
                Ok(Some(applied)) => Ok(applied),
                Ok(None) => return Ok(Reply::Iot(Box::new(iot_logging::not_logging_leader()))),
                Err(error) => Err(error),
            }
        } else {
            self.cluster.submit(command).await
        };
        self.proposal_latency.record(started.elapsed());
        let applied = applied?;
        let start = Instant::now();
        let result = self.wait_applied(applied.index).await;
        if let Some(histogram) = &self.apply_wait {
            histogram.record(start.elapsed());
        }
        result?;
        if fence || applied.reply.dynamic_security_mutated() {
            self.fence_peers(applied.index).await?;
        }
        Ok(applied.reply)
    }

    async fn wait_applied(&self, index: u64) -> Result<(), ClusterError> {
        // The leader applies before returning its reply; a follower can also
        // already have the result. Only lagging replicas need a timed wait.
        if *self.applied.borrow() >= index {
            return Ok(());
        }
        let mut observer = self.applied.clone();
        tokio::time::timeout(self.timeout, observer.wait_for(|applied| *applied >= index))
            .await
            .map_err(|_| {
                ClusterError::WriteUncertain(
                    "committed command did not apply on the local broker before its deadline"
                        .into(),
                )
            })?
            .map_err(|_| {
                ClusterError::WriteUncertain(
                    "local broker stopped after the command committed".into(),
                )
            })?;
        Ok(())
    }

    fn encode_mesh_request(request: &fast::Request) -> Result<Bytes, ClusterError> {
        rmp_serde::to_vec(request)
            .map(Bytes::from)
            .map_err(|error| ClusterError::MeshHandler(error.to_string()))
    }

    async fn request(&self, node: u64, request: &fast::Request) -> Result<(), ClusterError> {
        self.cluster
            .raft()
            .expect("only mesh routes send to peers")
            .mesh()
            .request(node, Self::encode_mesh_request(request)?)
            .await?;
        Ok(())
    }

    // Replies in the pending run are provisional until every remote handler
    // has finished. Return true if this publisher was taken over.
    async fn queue_fast(
        &self,
        live: &Live,
        node: u64,
        body: Result<Bytes, ClusterError>,
        reply: Reply,
        pending: &mut Option<fast::PeerBatch>,
        replies: &mut Vec<Reply>,
    ) -> Result<bool, ClusterError> {
        if pending
            .as_ref()
            .is_some_and(|batch| !body.as_ref().is_ok_and(|body| batch.can_append(node, body)))
            && self.flush_fast(live, pending, replies).await?
        {
            return Ok(true);
        }
        if live.taken.load(Ordering::Acquire) {
            if !self.flush_fast(live, pending, replies).await? {
                replies.push(Reply::Stale);
            }
            return Ok(true);
        }
        let body = match body {
            Ok(body) => body,
            Err(error) => {
                tracing::debug!(%error, node, "transient mesh delivery was not confirmed");
                replies.push(reply);
                return Ok(false);
            }
        };
        let batch = match pending {
            Some(batch) => {
                batch.push(body);
                batch
            }
            None => pending.insert(fast::PeerBatch::new(node, replies.len(), body)),
        };
        replies.push(reply);
        if batch.is_full() {
            return self.flush_fast(live, pending, replies).await;
        }
        Ok(false)
    }

    async fn flush_fast(
        &self,
        live: &Live,
        pending: &mut Option<fast::PeerBatch>,
        replies: &mut Vec<Reply>,
    ) -> Result<bool, ClusterError> {
        let Some(batch) = pending.take() else {
            return Ok(false);
        };
        if !live.taken.load(Ordering::Acquire) {
            let mesh = self
                .cluster
                .raft()
                .expect("only mesh routes send to peers")
                .mesh();
            match batch.bodies {
                fast::PeerBodies::One(body) => {
                    if let Err(error) = mesh.request(batch.node, body).await {
                        tracing::debug!(%error, node = batch.node, "transient mesh delivery was not confirmed");
                    }
                }
                fast::PeerBodies::Many(bodies) => {
                    // Never replay or advance beyond a burst whose completion is
                    // uncertain: a later replicated mutation could overtake it.
                    mesh.request_many(batch.node, bodies).await?;
                }
            }
        }
        let taken = live.taken.load(Ordering::Acquire);
        if taken {
            replies.truncate(batch.first_reply);
            replies.push(Reply::Stale);
        }
        Ok(taken)
    }

    async fn fence_peers(&self, index: u64) -> Result<(), ClusterError> {
        let cluster = match &self.cluster {
            Replica::Raft(cluster) => cluster,
            Replica::Database(db) => return db.fence(index).await,
        };
        // An acknowledged subscription (or ACL change) must already be
        // visible to any existing publisher's local routing replica. A down
        // node cannot host an active session until its next committed Boot.
        const MAX_IN_FLIGHT: usize = 8;
        let deadline = Instant::now()
            .checked_add(self.fence_timeout)
            .ok_or_else(|| {
                ClusterError::InvalidConfig("cluster routing fence timeout is too large".into())
            })?;
        let mut peers = cluster
            .voter_ids()
            .into_iter()
            .filter(|&node| node != self.owner.node)
            .peekable();
        let Some(first) = peers.next() else {
            return Ok(());
        };

        let body = Self::encode_mesh_request(&fast::Request::Fence(index))?;
        if peers.peek().is_none() {
            return self.fence_peer(first, &body, deadline).await;
        }
        // Peer mesh lanes are independent. Bound the fan-out and give even
        // the later peers the same deadline, not a fresh timeout per peer.
        let mut fences = stream::iter(std::iter::once(first).chain(peers))
            .map(|node| self.fence_peer(node, &body, deadline))
            .buffer_unordered(MAX_IN_FLIGHT);
        while let Some(result) = fences.next().await {
            result?;
        }
        Ok(())
    }

    async fn fence_peer(
        &self,
        node: u64,
        body: &Bytes,
        deadline: Instant,
    ) -> Result<(), ClusterError> {
        let cluster = self.cluster.raft().expect("mesh fence on a Raft broker");
        let expired =
            || ClusterError::WriteUncertain(format!("routing fence did not reach node {node}"));
        let notify = async {
            while Instant::now() < deadline {
                match cluster.mesh().request(node, body.clone()).await {
                    Ok(_) => return Ok(()),
                    Err(ClusterError::Shutdown) => return Err(ClusterError::Shutdown),
                    // Refused connections can recover without a Down event.
                    Err(_) => tokio::time::sleep(Duration::from_millis(30)).await,
                }
            }
            Err(expired())
        };
        // A suspended process can keep TCP open long after the quorum
        // fenced it. Never wait out a network timeout after applying Down.
        tokio::select! {
            biased;
            result = cluster.wait_voter_inactive(node) => result,
            result = notify => result,
            _ = tokio::time::sleep_until(deadline) => Err(expired()),
        }
    }

    async fn ensure_boot(&self) -> Result<(), BrokerError> {
        self.boot
            .get_or_try_init(|| async {
                let mut previous = self
                    .cluster
                    .read(|machine| machine.state.incarnation(self.owner.node));
                loop {
                    let reply = self
                        .submit(Command::Boot {
                            owner: self.owner,
                            previous,
                            now: self.wait_clock().await?.now(),
                        })
                        .await?;
                    if reply != Reply::Stale {
                        return Ok(());
                    }
                    previous = self
                        .cluster
                        .linearizable_read(|machine| machine.state.incarnation(self.owner.node))
                        .await?;
                }
            })
            .await
            .copied()
    }

    async fn security(&self, handle: &SecurityHandle, explicit: bool) -> Result<u64, BrokerError> {
        let snapshot = handle.0.snapshots.borrow().clone();
        let id = match handle.0.stable_id {
            Some(id) if id != 0 => id,
            None if snapshot.acl.is_none() => return Ok(0),
            _ => return Err(BrokerError::ClusterSecurity),
        };
        if snapshot.acl.is_some() && snapshot.text.is_none() {
            return Err(BrokerError::ClusterSecurity);
        }
        let initial = !(explicit && snapshot.reload);
        if initial && snapshot.text.is_none() {
            return Ok(id);
        }
        if initial
            && self
                .cluster
                .read(|machine| machine.state.acl_text(id).is_some())
        {
            return Ok(id);
        }
        match self
            .submit(Command::SetAcl {
                security: id,
                text: snapshot.text.clone(),
                initial,
            })
            .await?
        {
            Reply::InvalidAcl => Err(BrokerError::InvalidClusterAcl),
            _ => Ok(id),
        }
    }
}

struct Machine {
    state: State,
    config: Arc<ConfigCell>,
    owner: Owner,
    runtime: Arc<Mutex<Runtime>>,
    applied: watch::Sender<u64>,
    clock: watch::Sender<Option<ClockAnchor>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Applied {
    index: u64,
    reply: Reply,
}

impl Machine {
    fn clock_now(&self) -> Option<Duration> {
        let anchor = *self.clock.borrow();
        anchor.map(ClockAnchor::now)
    }

    fn refresh_clock(&self, previous: Option<Duration>) {
        if self.state.clock != previous {
            self.clock
                .send_replace(self.state.clock.map(|time| ClockAnchor {
                    time,
                    at: Instant::now(),
                }));
        }
    }

    fn emit(&self, effects: Vec<Effect>, save_dynamic_security: bool) {
        if !effects.is_empty() || save_dynamic_security {
            let mut runtime = self.runtime.lock().unwrap();
            if save_dynamic_security {
                runtime.save_dynamic_security(&self.state);
            }
            runtime.dispatch(effects, self.state.config(), self.owner, || {
                self.clock_now()
            });
        }
        self.applied.send_replace(self.state.applied);
    }
}

impl StateMachine for Machine {
    type Command = Command;
    type Response = Applied;

    const READ_VERSION: u16 = OLDEST_STATE_VERSION;
    const WRITE_VERSION: u16 = STATE_VERSION;

    fn apply(&mut self, index: u64, command: Command) -> Applied {
        let reload = matches!(&command, Command::ReloadLimits(_));
        let previous_clock = self.state.clock;
        let outcome = self.state.apply(command);
        self.refresh_clock(previous_clock);
        if reload {
            self.config.update(self.state.config());
        }
        self.state.applied = index;
        self.emit(outcome.effects, outcome.reply.dynamic_security_mutated());
        Applied {
            index,
            reply: outcome.reply,
        }
    }

    fn apply_with_retired(
        &mut self,
        index: u64,
        command: Command,
        retired: &BTreeSet<u64>,
    ) -> Applied {
        // A pressure report sent just before removal can be ordered after it.
        let command = match command {
            Command::StoragePressure { node, active } => Command::StoragePressure {
                node,
                active: active && !retired.contains(&node),
            },
            Command::Boot { owner, .. } if retired.contains(&owner.node) => {
                self.state.applied = index;
                self.applied.send_replace(index);
                return Applied {
                    index,
                    reply: Reply::Stale,
                };
            }
            Command::Sys(mut tick) => {
                tick.nodes.retain(|id, _| !retired.contains(id));
                Command::Sys(tick)
            }
            command => command,
        };
        self.apply(index, command)
    }

    fn on_members_removed(&mut self, index: u64, retired: &BTreeSet<u64>) {
        if self.state.remove_retired_storage_pressure(retired) {
            self.state.applied = index;
            self.applied.send_replace(index);
        }
    }

    fn on_node_event_with_time(&mut self, event: NodeEvent, app_time: Option<Duration>) {
        let effects = self.state.node_event(event, app_time);
        self.emit(effects, false);
    }

    fn lease_expiry_time(&self) -> Option<Duration> {
        self.clock_now()
    }

    fn snapshot(&self) -> Vec<u8> {
        self.state.snapshot()
    }

    fn restore(&mut self, bytes: &[u8]) -> Result<(), ClusterError> {
        let previous = self.state.restore(bytes)?;
        self.refresh_clock(previous.clock);
        if previous.storage_pressure.is_empty() && !self.state.storage_pressure.is_empty() {
            tracing::warn!(nodes = ?self.state.storage_pressure, "Cluster storage pressure is active");
        } else if !previous.storage_pressure.is_empty() && self.state.storage_pressure.is_empty() {
            tracing::warn!(nodes = ?previous.storage_pressure, "Cluster storage pressure has cleared");
        }
        let previous_dynamic = previous.dynamic_policy().map(|(revision, _)| revision);
        let skipped = self.state.applied > previous.applied;
        let mut runtime = self.runtime.lock().unwrap();
        self.config.update(self.state.config());
        if previous_dynamic != self.state.dynamic_policy().map(|(revision, _)| revision) {
            runtime.save_dynamic_security(&self.state);
        }
        runtime.live.retain(|_, live| {
            if self.state.owns(self.owner, &live.lease) {
                // An offline inbox only grows between attempts. Recover
                // enqueue wakes skipped while installing a newer snapshot.
                if skipped
                    && let Some(before) = previous.offline_lazy_pending(&live.lease)
                    && let Some(after) = self.state.offline_lazy_pending(&live.lease)
                    && after > before
                {
                    live.bridge_queued(after);
                }
                if skipped && self.state.has_reserved_outbound(&live.lease) {
                    live.interrupt_outbound();
                } else if self.state.has_outbound(&live.lease) {
                    live.ready.notify_one();
                }
                true
            } else {
                live.close();
                false
            }
        });
        shrink_registry(&mut runtime.live);
        runtime
            .cleanup
            .retain(|_, disconnect| self.state.owns(self.owner, &disconnect.lease));
        runtime
            .disconnecting
            .retain(|_, disconnect| self.state.owns(self.owner, &disconnect.lease));
        if skipped
            && runtime.cleanup_changed.is_some()
            && let Some(now) = self.clock_now()
        {
            for (id, epoch) in self.state.owned_leases(self.owner) {
                if !runtime.live.contains_key(&epoch)
                    && !runtime.disconnecting.contains_key(&epoch)
                    && !runtime.cleanup.contains_key(&epoch)
                {
                    runtime.queue_disconnect(
                        Lease {
                            id: id.clone(),
                            epoch,
                        },
                        false,
                        None,
                        now,
                        true,
                    );
                }
            }
        }
        if let Some(resolver) = &mut runtime.verdict_resolver
            && let Some(now) = self.clock_now()
        {
            resolver.redrive(&self.state, now, |target| {
                target.owner().is_none_or(|owner| owner == self.owner)
            });
        }
        self.applied.send_replace(self.state.applied);
        Ok(())
    }

    fn restore_versioned_with_retired(
        &mut self,
        version: u16,
        bytes: &[u8],
        retired: &BTreeSet<u64>,
    ) -> Result<(), ClusterError> {
        self.restore_versioned(version, bytes)?;
        self.state.remove_retired_storage_pressure(retired);
        Ok(())
    }
}

impl Runtime {
    fn remove_live(&mut self, epoch: Epoch) -> Option<Arc<Live>> {
        let live = self.live.remove(&epoch);
        shrink_registry(&mut self.live);
        live
    }

    fn remove_pending(&mut self, token: ClaimToken) -> Option<Pending> {
        let pending = self.pending.remove(&token);
        shrink_registry(&mut self.pending);
        pending
    }

    fn queue_disconnect(
        &mut self,
        lease: Lease,
        graceful: bool,
        expiry: Option<u32>,
        now: Duration,
        from_snapshot: bool,
    ) {
        self.retry_disconnect(Disconnect {
            lease,
            graceful,
            expiry,
            now,
            lifecycle: None,
            from_snapshot,
        });
    }

    fn retry_disconnect(&mut self, disconnect: Disconnect) {
        self.cleanup.insert(disconnect.lease.epoch, disconnect);
        if let Some(changed) = &self.cleanup_changed {
            changed.send_replace(());
        }
    }

    fn clear_disconnect(&mut self, epoch: Epoch) {
        self.disconnecting.remove(&epoch);
        self.cleanup.remove(&epoch);
    }

    fn apply_local(
        &mut self,
        command: Command,
        config: &ConfigCell,
        security: Option<&SecurityHandle>,
    ) -> Reply {
        let local = self.local.as_mut().unwrap();
        local.update_security(security);
        let changes = local.state.persistence_changes;
        let reload = matches!(&command, Command::ReloadLimits(_));
        let reply = local.state.apply_into(command, &mut local.effects);
        if reload {
            config.update(local.state.config());
        }
        if reply.dynamic_security_mutated() {
            self.dynamic_security_dirty =
                self.write_registered_dynamic_security(&self.local.as_ref().unwrap().state);
        }
        let local = self.local.as_mut().unwrap();
        if !local.effects.is_empty() {
            let mut effects = std::mem::take(&mut local.effects);
            let effective = local.state.config().clone();
            self.dispatch(effects.drain(..), &effective, Owner::LOCAL, || None);
            // A single shared scratch buffer amortizes even broad fan-out.
            // Do not retain the high-water mark of an exceptional broadcast.
            if effects.capacity() * size_of::<Effect>() <= 1024 * 1024 {
                self.local.as_mut().unwrap().effects = effects;
            }
        }
        let local = self.local.as_ref().unwrap();
        if local.state.persistence_changes != changes {
            local.notify_persistence_change();
        }
        reply
    }

    fn dispatch(
        &mut self,
        effects: impl IntoIterator<Item = Effect>,
        config: &BrokerConfig,
        here: Owner,
        now: impl Fn() -> Option<Duration>,
    ) {
        for effect in effects {
            match effect {
                Effect::Attach {
                    owner,
                    token,
                    lease,
                } if owner == here => {
                    if let Some(pending) = self.pending.get_mut(&token) {
                        let live = Arc::new(Live::new(
                            lease,
                            pending.transient,
                            pending.receive_maximum,
                            pending.peer_address.clone(),
                        ));
                        self.live.insert(live.lease.epoch, live.clone());
                        pending.live = Some(live);
                    } else if self.cleanup_changed.is_some()
                        && let Some(now) = now()
                    {
                        // A Claim reported uncertain may still commit. No
                        // socket owns this epoch, so clean it up as a lost one.
                        self.queue_disconnect(lease, false, None, now, false);
                    }
                }
                Effect::Attach { .. } => {}
                Effect::Deliver { owner, packet } => self.deliver(owner, packet, config),
                Effect::Ready(lease) => {
                    if let Some(live) = self.live.get(&lease.epoch) {
                        live.ready.notify_one();
                    }
                }
                Effect::BridgeOffline(owner) => {
                    if let Some(live) = self.live.get(&owner) {
                        // Reset in apply order so a subsequent queued delivery
                        // cannot be cleared by a late transport wakeup.
                        live.bridge_queue_peak.store(0, Ordering::Relaxed);
                    }
                }
                Effect::BridgeQueued { owner, pending } => {
                    if let Some(live) = self.live.get(&owner) {
                        live.bridge_queued(pending);
                    }
                }
                Effect::ReservedOutbound { owner, packet } => {
                    if let Some(live) = self.live.get(&owner) {
                        let mut outbox = live.outbox.lock().unwrap();
                        if outbox.interrupted {
                            continue;
                        }
                        let first = outbox.packets.is_empty();
                        outbox.packets.push_back(packet);
                        drop(outbox);
                        if first {
                            live.ready.notify_one();
                        }
                    }
                }
                Effect::IotDirect { owner, packet } => {
                    let Some(live) = self.live.get(&owner) else {
                        continue;
                    };
                    let mut outbox = live.outbox.lock().unwrap();
                    let maximum = if config.max_queued_messages == 0 {
                        32
                    } else {
                        config.max_queued_messages.min(32)
                    };
                    if outbox.interrupted || outbox.packets.len() >= maximum {
                        continue;
                    }
                    outbox.packets.push_back(Outbound::Publish {
                        delivery: packet,
                        id: None,
                        dup: false,
                    });
                    drop(outbox);
                    live.ready.notify_one();
                }
                Effect::IotDirectAck(nonce) => {
                    if let Some(waiter) = self
                        .iot_confirmations
                        .get_mut(&nonce)
                        .and_then(Option::take)
                    {
                        let _ = waiter.send(());
                    }
                }
                Effect::Takeover(owner) => {
                    self.clear_disconnect(owner);
                    if let Some(live) = self.remove_live(owner) {
                        live.close();
                    }
                }
                Effect::Kick(owner) => {
                    self.clear_disconnect(owner);
                    if let Some(live) = self.remove_live(owner) {
                        live.kicked.store(true, Ordering::Release);
                        live.close();
                    }
                }
                Effect::Expired(id) => tracing::info!("Expiring client {id} due to timeout."),
                Effect::QueueFull(id) => report_drop(&id),
                Effect::NeedVerdicts { target, keys } => {
                    self.request_verdicts(here, target, keys);
                }
            }
        }
    }

    fn deliver(&mut self, epoch: Epoch, mut packet: Delivery, config: &BrokerConfig) {
        let Some(live) = self.live.get(&epoch) else {
            return;
        };
        let Some(inbox) = &live.inbox else {
            return;
        };
        let result = {
            let mut inbox = inbox.lock().unwrap();
            // database.c: db__message_insert_outgoing uses the recipient's version.
            // A transient inbox has a receive maximum only for MQTT 5, so the
            // mesh publication does not need to carry the protocol version.
            if packet.dedup_id.is_some() && inbox.receive_maximum.is_some() {
                packet.dedup_id = None;
            }
            let result = inbox.offer(packet, true, QoS::ExactlyOnce, config);
            if matches!(result, Offer::Queued | Offer::FirstDrop | Offer::Dropped)
                && let Some(local) = &mut self.local
                && local.backlogged_recipient.is_none()
                && inbox.backlogged()
            {
                local.backlogged_recipient = Some(epoch);
            }
            result
        };
        if matches!(result, Offer::Dropped | Offer::FirstDrop) {
            self.transient_drops += 1;
        }
        if result == Offer::FirstDrop {
            report_drop(&live.lease.id);
        }
        if result == Offer::Queued
            && let Some(local) = &mut self.local
        {
            local.state.persistence_changes += 1;
        }
        if result == Offer::Ready {
            live.ready.notify_one();
        }
    }
}

impl LocalLog {
    fn flush_transient_acks(&mut self, pending: &AtomicU64) {
        let count = pending.swap(0, Ordering::SeqCst);
        if count != 0 {
            self.state.persistence_changes += count;
            self.notify_persistence_change();
        }
    }

    fn notify_persistence_change(&self) {
        if let Some(changed) = &self.persistence_changed {
            changed.send_replace(self.state.persistence_changes);
        }
    }

    fn update_security(&mut self, new: Option<&SecurityHandle>) {
        let revision = SECURITY_REVISION.load(Ordering::Acquire);
        if self.security_revision != revision {
            self.security_revision = revision;
            self.prune_security_watches(true);
        }
        if let Some(handle) = new {
            self.security.entry(handle.0.id).or_insert_with(|| {
                let snapshots = handle.0.snapshots.subscribe();
                self.state
                    .install_local_acl(handle.0.id, snapshots.borrow().acl.clone());
                snapshots
            });
        }
    }

    fn prune_security_watches(&mut self, update: bool) {
        self.security.retain(|&id, snapshots| {
            let changed = snapshots.has_changed();
            if changed.is_err() || update && matches!(changed, Ok(true)) {
                // Keep the last ACL for any offline sessions and retained
                // sources, but not the password file or the listener handle.
                self.state
                    .install_local_acl(id, snapshots.borrow_and_update().acl.clone());
            }
            changed.is_ok()
        });
        shrink_registry(&mut self.security);
    }
}

fn report_drop(id: &str) {
    tracing::info!("Outgoing messages are being dropped for client {id}.");
}

fn lifecycle_disconnect_operation(
    graceful: bool,
    now: Duration,
    expiry: Option<u32>,
    lifecycle: Option<LifecycleEnd>,
) -> Operation {
    match lifecycle {
        Some(reason) => Operation::IotLifecycleDisconnect {
            graceful,
            now,
            expiry,
            reason,
        },
        None => Operation::Disconnect {
            graceful,
            now,
            expiry,
        },
    }
}

fn new_token() -> Result<[u8; 16], BrokerError> {
    let mut token = [0; 16];
    getrandom::fill(&mut token).map_err(BrokerError::ClientId)?;
    Ok(token)
}

fn wall_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

struct PendingClaim<'a> {
    broker: &'a Broker,
    token: ClaimToken,
    finished: bool,
}

impl PendingClaim<'_> {
    fn take(&mut self) -> Option<Pending> {
        self.finished = true;
        self.broker
            .0
            .runtime
            .lock()
            .unwrap()
            .remove_pending(self.token)
    }
}

impl Drop for PendingClaim<'_> {
    fn drop(&mut self) {
        if !self.finished
            && let Some(live) = self.take().and_then(|pending| pending.live)
        {
            self.broker
                .detach_cancelled(live.lease.clone(), false, None);
        }
    }
}

fn shrink_registry<K: std::hash::Hash + Eq, V>(registry: &mut HashMap<K, V>) {
    let len = registry.len();
    if registry.capacity() > 256 && len <= registry.capacity() / 8 {
        registry.shrink_to((len * 2).max(64));
    }
}

struct DisconnectAttempt<'a> {
    broker: &'a Broker,
    epoch: Epoch,
    done: bool,
}

impl Drop for DisconnectAttempt<'_> {
    fn drop(&mut self) {
        let mut runtime = self.broker.0.runtime.lock().unwrap();
        if let Some(disconnect) = runtime.disconnecting.remove(&self.epoch)
            && !self.done
        {
            runtime.retry_disconnect(disconnect);
        }
    }
}

struct Permit<'a> {
    inner: &'a Inner,
    listener: Option<Arc<crate::ListenerPolicy>>,
    security: u64,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut runtime = self.inner.runtime.lock().unwrap();
        runtime.connections -= 1;
        if let Some(listener) = self.listener.take() {
            let key = Arc::as_ptr(&listener) as usize;
            let count = runtime.listeners.get_mut(&key).unwrap();
            *count -= 1;
            if *count == 0 {
                runtime.listeners.remove(&key);
                shrink_registry(&mut runtime.listeners);
            }
        }
        if let Some(local) = &mut runtime.local
            && local
                .security
                .get(&self.security)
                .is_some_and(|watch| watch.has_changed().is_err())
        {
            let watch = local.security.remove(&self.security).unwrap();
            local
                .state
                .install_local_acl(self.security, watch.borrow().acl.clone());
            shrink_registry(&mut local.security);
        }
    }
}

// Transient inboxes and send effects belong to this node, not the Raft
// state machine. Sweep them even if all their sockets are stalled.
async fn expire_live_queues(inner: Weak<Inner>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
        }
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let broker = Broker(inner);
        let now = broker.now();
        let mut runtime = broker.0.runtime.lock().unwrap();
        if let Some(local) = &mut runtime.local {
            local.prune_security_watches(false);
        }
        let config = broker.0.config.startup();
        for live in runtime.live.values() {
            if let Some(inbox) = &live.inbox {
                let mut inbox = inbox.lock().unwrap();
                if inbox
                    .next_expiry()
                    .is_some_and(|time| time.saturating_sub(Duration::from_secs(3600)) <= now)
                    && inbox.expire(now) != 0
                {
                    if inbox.has_outbound(config) {
                        live.ready.notify_one();
                    }
                    live.drained.notify_waiters();
                }
            }
            live.outbox.lock().unwrap().expire(now);
        }
    }
}

async fn expire_local(inner: Weak<Inner>, mut changed: watch::Receiver<()>) {
    loop {
        let deadline = {
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let Log::Local {
                started,
                wall_origin,
                ..
            } = &inner.log
            else {
                unreachable!()
            };
            let mut runtime = inner.runtime.lock().unwrap();
            let now = wall_origin.saturating_add(started.elapsed());
            if runtime.local.as_ref().unwrap().state.expiry_due(now) {
                runtime.apply_local(Command::Expire(now), &inner.config, None);
            }
            let local = runtime.local.as_mut().unwrap();
            if let Some(time) = local
                .state
                .next_expiry()
                .filter(|_| !*inner.shutdown.borrow())
            {
                started
                    .checked_add(time.saturating_sub(*wall_origin))
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400))
            } else {
                local.expiry_running = false;
                return;
            }
        };
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {},
            result = changed.changed() => if result.is_err() { return; },
        }
    }
}

async fn cleanup_connections(
    inner: Weak<Inner>,
    tick: Duration,
    mut changed: watch::Receiver<()>,
    mut shutdown: watch::Receiver<bool>,
) {
    const BATCH: usize = 64;
    let mut interval = tokio::time::interval(tick);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut cursor = 0;
    let mut more = false;
    loop {
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            result = changed.changed() => if result.is_err() { return; },
            _ = interval.tick() => {},
            _ = std::future::ready(()), if more => {},
        }
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let Log::Replicated(log) = &inner.log else {
            unreachable!()
        };
        let broker = Broker(inner.clone());
        more = false;
        if log.cluster.leader().is_none() {
            continue;
        }
        let batch: Vec<_> = log.cluster.read(|machine| {
            let runtime = inner.runtime.lock().unwrap();
            use std::ops::Bound::{Excluded, Unbounded};
            let mut batch = Vec::new();
            let mut pending = None;
            let start = cursor;
            for (&epoch, disconnect) in runtime
                .cleanup
                .range((Excluded(start), Unbounded))
                .chain(runtime.cleanup.range(..=start))
            {
                cursor = epoch;
                if disconnect.from_snapshot {
                    let (ids, bridge) = pending.get_or_insert_with(|| {
                        let mut ids = BTreeSet::new();
                        let mut bridge = false;
                        for claim in runtime.pending.values() {
                            ids.insert(claim.client_id.as_ref());
                            bridge |= claim.bridge;
                        }
                        (ids, bridge)
                    });
                    if ids.contains(disconnect.lease.id.as_ref())
                        || *bridge && machine.state.bridge_remote_id(&disconnect.lease).is_some()
                    {
                        continue;
                    }
                }
                batch.push((
                    disconnect.clone(),
                    machine.state.owns(log.owner, &disconnect.lease),
                ));
                if batch.len() == BATCH {
                    break;
                }
            }
            batch
        });
        more = batch.len() == BATCH;
        let mut attempts = stream::iter(batch)
            .map(|(disconnect, owns)| {
                let broker = &broker;
                async move {
                    let epoch = disconnect.lease.epoch;
                    // This retry is safe after an uncertain write: epoch checks
                    // cannot disconnect a successor or publish the old Will twice.
                    let result = if owns {
                        broker.disconnect(disconnect).await
                    } else {
                        Ok(())
                    };
                    (epoch, result)
                }
            })
            .buffer_unordered(BATCH);
        while let Some((epoch, result)) = attempts.next().await {
            if let Err(error) = result {
                more = false;
                tracing::debug!(%error, "could not clean up closed connection");
            } else {
                inner.runtime.lock().unwrap().cleanup.remove(&epoch);
            }
        }
    }
}

async fn cluster_maintenance(
    inner: Weak<Inner>,
    tick: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(tick);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut leader = None;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = interval.tick() => {
                let Some(inner) = inner.upgrade() else { return; };
                let Log::Replicated(log) = &inner.log else { unreachable!() };
                let metrics = log.cluster.raft().map(Cluster::metrics);
                if metrics.as_ref().is_some_and(|m| !m.running) { return; }
                let current = log.cluster.leader();
                if current != leader {
                    leader = current;
                    if let Some(leader_id) = leader && metrics.is_some() {
                        tracing::info!(leader_id, node_id = log.owner.node, "cluster raft leader");
                    }
                }
                if leader == Some(log.owner.node)
                    && let Err(error) = log.tick_clock().await
                {
                    tracing::debug!(%error, "session-expiry tick did not complete");
                }
                if leader.is_some() && log.boot.get().is_none() && log.clock_anchor().is_some() {
                    // Replicated node incarnation fences sessions from an old
                    // process even if it restarted before the lease expired.
                    if let Err(error) = log.ensure_boot().await {
                        tracing::debug!(%error, "could not commit local broker incarnation");
                    }
                }
                let node = log.owner.node;
                if let Some(active) = metrics.map(|m| m.storage_pressure)
                    && leader.is_some()
                    && log.boot.get().is_some()
                    && log.cluster.read(|machine| machine.state.storage_pressure.contains(&node)) != active
                    && let Err(error) = log.submit(Command::StoragePressure { node, active }).await
                {
                    tracing::debug!(%error, node, active, "could not commit local storage pressure");
                }
                if inner.external_enabled.load(Ordering::Acquire) {
                    Broker(inner).redrive_verdicts();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mqx_codec::v5::ReasonCode as R;

    use super::*;
    use crate::{inbox::Publisher, state::SessionSettings};

    #[test]
    fn disconnect_retry_handoff_excludes_active_and_fenced_attempts() {
        let broker = Broker::new(BrokerConfig::default());
        let (changed, received) = watch::channel(());
        {
            let mut runtime = broker.0.runtime.lock().unwrap();
            runtime.cleanup_changed = Some(changed);
            for epoch in [1, 2, 3] {
                runtime.disconnecting.insert(
                    epoch,
                    Disconnect {
                        lease: Lease {
                            id: "client".into(),
                            epoch,
                        },
                        graceful: true,
                        expiry: Some(7),
                        now: Duration::from_secs(4),
                        lifecycle: None,
                        from_snapshot: false,
                    },
                );
            }
        }
        let attempt = |epoch, done| DisconnectAttempt {
            broker: &broker,
            epoch,
            done,
        };
        {
            let runtime = broker.0.runtime.lock().unwrap();
            assert!(runtime.cleanup.is_empty());
            assert!(!received.has_changed().unwrap());
        }
        drop(attempt(1, true));
        drop(attempt(2, false));
        broker.0.runtime.lock().unwrap().clear_disconnect(3);
        drop(attempt(3, false));

        let runtime = broker.0.runtime.lock().unwrap();
        assert!(runtime.disconnecting.is_empty());
        assert_eq!(runtime.cleanup.len(), 1);
        let retry = &runtime.cleanup[&2];
        assert!(retry.graceful);
        assert_eq!(retry.expiry, Some(7));
        assert_eq!(retry.now, Duration::from_secs(4));
        assert!(received.has_changed().unwrap());
    }

    async fn wait_for_cluster_ready<const N: usize>(brokers: [&Broker; N]) {
        let logs = brokers.map(|broker| match &broker.0.log {
            Log::Replicated(log) => log,
            Log::Local { .. } => unreachable!(),
        });
        let members = logs.map(|log| log.cluster.raft().unwrap().membership_control());
        // Startup returns before election, lease renewal, and the first clock
        // commit. Keep that work outside the tests' claim and cleanup deadlines.
        tokio::time::timeout(Duration::from_secs(20), async {
            let mut checks = tokio::time::interval(Duration::from_millis(10));
            checks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                for member in &members {
                    member.wait_serving().await.unwrap();
                }
                if logs.iter().zip(&members).all(|(log, member)| {
                    member.lease_valid_until().is_some()
                        && log.clock_anchor().is_some()
                        && log.boot.get().is_some()
                }) {
                    break;
                }
                checks.tick().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            let status = std::array::from_fn::<_, N, _>(|i| {
                (
                    logs[i].cluster.raft().unwrap().metrics(),
                    members[i].lease_valid_until(),
                    logs[i].clock_anchor(),
                    logs[i].boot.get().is_some(),
                )
            });
            panic!("cluster did not become ready (Raft, lease, clock, boot): {status:?}");
        });
    }

    #[test]
    fn steering_absorbs_small_corrections_but_bounds_a_bad_wall_clock() {
        let seconds = Duration::from_secs;
        let base = Some(seconds(1_000));
        let elapsed = seconds(10);
        let future = seconds(365 * 24 * 3600);
        assert_eq!(steer_clock(base, elapsed, future), seconds(1_020));
        assert_eq!(steer_clock(base, elapsed, Duration::ZERO), seconds(1_005));
        assert_eq!(steer_clock(base, elapsed, seconds(1_011)), seconds(1_011));
        assert_eq!(steer_clock(None, elapsed, future), future);
        assert_eq!(steer_clock(base, Duration::ZERO, future), seconds(1_000));
        assert_eq!(
            steer_clock(Some(Duration::MAX), elapsed, Duration::ZERO),
            Duration::MAX
        );
    }

    #[tokio::test(start_paused = true)]
    async fn replay_and_restore_anchor_only_when_the_committed_clock_advances() {
        let config = Arc::new(BrokerConfig::default());
        let machine = || Machine {
            state: State::new(config.clone()),
            config: Arc::new(ConfigCell::new(config.clone())),
            owner: Owner {
                node: 1,
                incarnation: [0; 16],
            },
            runtime: Arc::default(),
            applied: watch::Sender::new(0),
            clock: watch::Sender::new(None),
        };
        let mut follower = machine();
        let time = Duration::from_secs(1_000);
        let first = Command::AdvanceClock {
            previous: None,
            now: time,
        };
        assert_eq!(follower.clock_now(), None);
        follower.apply(1, first.clone());
        let original = *follower.clock.borrow();
        let elapsed = Duration::from_secs(4);
        tokio::time::advance(elapsed).await;
        follower.apply(2, first);
        follower.apply(
            3,
            Command::AdvanceClock {
                previous: Some(time),
                now: time,
            },
        );
        assert_eq!(*follower.clock.borrow(), original);
        assert_eq!(follower.clock_now(), Some(time + elapsed));
        let unchanged = follower.snapshot();
        follower.restore(&unchanged).unwrap();
        assert_eq!(*follower.clock.borrow(), original);

        let now = time + elapsed * 2;
        follower.apply(
            4,
            Command::AdvanceClock {
                previous: Some(time),
                now,
            },
        );
        assert_eq!(follower.clock_now(), Some(now));
        let mut restarted = machine();
        tokio::time::advance(Duration::from_secs(60)).await;
        restarted.restore(&follower.snapshot()).unwrap();
        assert_eq!(restarted.clock_now(), Some(now));
    }

    #[tokio::test(start_paused = true)]
    async fn watchdog_accepts_progress_after_runtime_contention() {
        let broker = Broker::new(BrokerConfig::default());
        let mut probe = std::pin::pin!(broker.check_local_liveness());
        {
            let _active = broker.0.runtime.lock().unwrap();
            let mut cx = std::task::Context::from_waker(futures_util::task::noop_waker_ref());
            assert!(probe.as_mut().poll(&mut cx).is_pending());
        }
        assert!(probe.await);
    }

    #[test]
    fn a_drained_outbox_releases_burst_capacity_without_reordering() {
        let live = Live::new(
            Lease {
                id: "sink".into(),
                epoch: 1,
            },
            false,
            None,
            None,
        );
        let ids = (1..=1024).map(|id| PacketId::new(id).unwrap());
        live.outbox
            .lock()
            .unwrap()
            .packets
            .extend(ids.clone().map(Outbound::Release));
        for id in ids {
            assert_eq!(live.pop_reserved().unwrap(), Some(Outbound::Release(id)));
        }
        assert!(live.outbox.lock().unwrap().packets.capacity() <= 256);
    }

    #[tokio::test]
    async fn an_unrepresentable_routing_fence_timeout_is_rejected_before_start() {
        let storage = tempfile::tempdir().unwrap();
        let address = "127.0.0.1:0".parse().unwrap();
        let mut cluster = ClusterConfig::new(
            1,
            address,
            BTreeMap::from([(1, address)]),
            storage.path().join("node"),
            mqx_cluster::ClusterSecurity::InsecurePlaintext,
        );
        cluster.lease_timeout = Duration::MAX;
        assert!(matches!(
            Broker::clustered(BrokerConfig::default(), cluster).await,
            Err(BrokerError::Cluster(ClusterError::InvalidConfig(message)))
                if message == "cluster routing fence timeout is too large"
        ));
    }

    #[tokio::test]
    async fn temporary_listener_security_does_not_outlive_the_socket() {
        use mqx_codec::{Connect, Packet, ProtocolVersion, encode};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let broker = Broker::new(BrokerConfig {
            allow_anonymous: true,
            ..BrokerConfig::default()
        });
        let mut frame = bytes::BytesMut::new();
        encode(
            &Packet::Connect(Connect {
                protocol: ProtocolVersion::V311,
                is_bridge: false,
                clean_session: true,
                keep_alive: 0,
                client_id: "client".into(),
                will: None,
                username: None,
                password: None,
            }),
            &mut frame,
        )
        .unwrap();
        for _ in 0..64 {
            let listener = Arc::new(crate::ListenerPolicy {
                max_connections: 1,
                ..crate::ListenerPolicy::default()
            });
            let security = Arc::downgrade(&listener.security.0);
            let serving = broker.clone();
            let (mut peer, server) = tokio::io::duplex(128);
            let task = tokio::spawn(async move {
                serving
                    .serve(
                        server,
                        ConnectionInfo {
                            listener,
                            ..ConnectionInfo::default()
                        },
                    )
                    .await
            });
            peer.write_all(&frame).await.unwrap();
            let mut connack = [0; 4];
            peer.read_exact(&mut connack).await.unwrap();
            assert_eq!(connack, [0x20, 2, 0, 0]);
            drop(peer);
            task.await.unwrap().unwrap();
            assert!(security.upgrade().is_none());
        }
        let runtime = broker.0.runtime.lock().unwrap();
        assert!(runtime.live.is_empty());
        assert!(runtime.pending.is_empty());
        assert!(runtime.listeners.is_empty());
        assert!(runtime.local.as_ref().unwrap().security.is_empty());
        assert_eq!(runtime.connections, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_reservations_close_a_backpressured_socket_without_keepalive() {
        use mqx_codec::{Connect, Packet, ProtocolVersion, encode};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let broker = Broker::new(BrokerConfig {
            allow_anonymous: true,
            ..BrokerConfig::default()
        });
        let (mut peer, server) = tokio::io::duplex(8);
        let serving = broker.clone();
        let task =
            tokio::spawn(async move { serving.serve(server, ConnectionInfo::default()).await });
        let mut frame = bytes::BytesMut::new();
        encode(
            &Packet::Connect(Connect {
                protocol: ProtocolVersion::V311,
                is_bridge: false,
                clean_session: true,
                keep_alive: 0,
                client_id: "sink".into(),
                will: None,
                username: None,
                password: None,
            }),
            &mut frame,
        )
        .unwrap();
        peer.write_all(&frame).await.unwrap();
        let mut connack = [0; 4];
        peer.read_exact(&mut connack).await.unwrap();
        assert_eq!(connack, [0x20, 2, 0, 0]);
        let live = broker
            .0
            .runtime
            .lock()
            .unwrap()
            .live
            .values()
            .next()
            .unwrap()
            .clone();
        let message = Publication::legacy(
            mqx_codec::Publish {
                topic: "large".into(),
                payload: Bytes::from(vec![1; 512]),
                qos: QoS::AtMostOnce,
                packet_id: None,
                dup: false,
                retain: false,
            },
            broker.now(),
        )
        .into_message(Publisher {
            id: "source".into(),
            username: None,
            security: 0,
            dynamic_security: None,
            external: None,
            device_target: None,
        });
        broker.0.runtime.lock().unwrap().deliver(
            live.lease.epoch,
            Delivery {
                message,
                qos: QoS::AtMostOnce,
                retain: false,
                dedup_id: None,
                subscription_identifier: 0,
            },
            broker.0.config.startup(),
        );
        let mut header = [0; 1];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [0x30]);
        live.interrupt_outbound();
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            result,
            Err(BrokerError::Cluster(ClusterError::WriteUncertain(_)))
        ));
        assert_eq!(broker.metrics().connections, 0);
    }

    #[tokio::test]
    async fn cluster_detach_without_a_tokio_handle_releases_session_admission() {
        let storage = tempfile::tempdir().unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut cluster = ClusterConfig::new(
            1,
            address,
            BTreeMap::from([(1, address)]),
            storage.path().join("node"),
            mqx_cluster::ClusterSecurity::InsecurePlaintext,
        );
        cluster.storage_reserve = Some(0);
        let broker = Broker::clustered(
            BrokerConfig {
                global_max_clients: 1,
                ..BrokerConfig::default()
            },
            cluster,
        )
        .await
        .unwrap();
        wait_for_cluster_ready([&broker]).await;
        let Log::Replicated(log) = &broker.0.log else {
            unreachable!()
        };
        let security = SecurityHandle::default();
        let claim = |id: &str| Claim {
            publisher: Publisher {
                id: id.into(),
                username: None,
                security: 0,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            clean_start: true,
            bridge: false,
            max_qos: QoS::ExactlyOnce,
            will: None,
            v5: None,
            now: Duration::ZERO,
            internal_bridge: None,
            dynamic_security_revision: None,
            verdicts: Vec::new(),
            username_verified: false,
            iot_authorization: None,
        };
        let ClaimResult::Accepted(live, false) =
            broker.claim(&security, claim("old"), None).await.unwrap()
        else {
            panic!("original claim");
        };
        let lease = live.lease.clone();
        let closing = broker.clone();
        std::thread::spawn(move || closing.detach_cancelled(lease, false, None))
            .join()
            .unwrap();

        let mut applied = log.applied.clone();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                drop(applied.borrow_and_update());
                if broker.metrics().sessions == 0 {
                    break;
                }
                applied.changed().await.unwrap();
            }
        })
        .await
        .expect("cancelled connection did not release its replicated session");
        assert!(matches!(
            broker.claim(&security, claim("new"), None).await.unwrap(),
            ClaimResult::Accepted(_, false)
        ));
        broker.shutdown_cluster().await.unwrap();
    }

    #[test]
    fn reserved_send_effect_releases_payload_but_preserves_its_reply_slot() {
        let message = Publication::legacy(
            mqx_codec::Publish {
                dup: false,
                qos: QoS::AtLeastOnce,
                retain: false,
                topic: "queue".into(),
                packet_id: PacketId::new(1),
                payload: Bytes::from_static(b"held"),
            },
            Duration::ZERO,
        )
        .into_message(Publisher {
            id: "publisher".into(),
            username: None,
            security: 0,
            dynamic_security: None,
            external: None,
            device_target: None,
        });
        let payload = Arc::downgrade(&message);
        let id = PacketId::new(1);
        let mut outbox = Outbox::default();
        outbox.packets.push_back(Outbound::Publish {
            delivery: Delivery {
                message,
                qos: QoS::AtLeastOnce,
                retain: false,
                dedup_id: None,
                subscription_identifier: 0,
            },
            id,
            dup: false,
        });

        outbox.expire(crate::inbox::MAX_MESSAGE_AGE);
        assert!(payload.upgrade().is_none());
        assert_eq!(outbox.packets.pop_front(), Some(Outbound::Expired(id)));
    }

    #[test]
    fn enabling_change_autosave_includes_prior_clean_session_acks() {
        use crate::inbox::Ack;

        let broker = Broker::new(BrokerConfig::default());
        broker.count_transient_ack(Ack::Acknowledged);
        assert_eq!(broker.persistence_snapshot(false).unwrap().0, 1);
        broker.count_transient_ack(Ack::Acknowledged);
        let mut changes = broker.watch_persistence_changes().unwrap();
        assert_eq!(*changes.borrow_and_update(), 2);
        broker.count_transient_ack(Ack::Acknowledged);
        assert!(changes.has_changed().unwrap());
        assert_eq!(*changes.borrow_and_update(), 3);
        assert_eq!(broker.persistence_snapshot(false).unwrap().0, 3);
    }

    #[test]
    fn dropping_the_last_autosave_watch_restores_lock_free_ack_accounting() {
        use crate::inbox::Ack;

        let broker = Broker::new(BrokerConfig::default());
        let mut first = broker.watch_persistence_changes().unwrap();
        broker.count_transient_ack(Ack::Acknowledged);
        assert_eq!(*first.borrow_and_update(), 1);
        drop(first);
        broker.count_transient_ack(Ack::Acknowledged);
        let Log::Local { transient_acks, .. } = &broker.0.log else {
            unreachable!()
        };
        broker.count_transient_ack(Ack::Acknowledged);
        // The mutation watermark is no longer flushed per ACK, but the
        // pending count is included when a watcher returns.
        assert_eq!(transient_acks.load(Ordering::SeqCst), 2);

        let mut resumed = broker.watch_persistence_changes().unwrap();
        assert_eq!(*resumed.borrow_and_update(), 3);
        broker.count_transient_ack(Ack::Acknowledged);
        assert_eq!(*resumed.borrow_and_update(), 4);
    }

    #[tokio::test]
    async fn local_publish_batch_routes_in_order_and_rejects_a_taken_over_publisher() {
        for persistent in [false, true] {
            let broker = Broker::new(BrokerConfig::default());
            let security = SecurityHandle::default();
            let claim = |id: &str| Claim {
                publisher: Publisher {
                    id: Arc::from(id),
                    username: None,
                    security: 0,
                    dynamic_security: None,
                    external: None,
                    device_target: None,
                },
                clean_start: !persistent,
                bridge: false,
                max_qos: QoS::ExactlyOnce,
                will: None,
                v5: None,
                now: Duration::ZERO,
                internal_bridge: None,
                dynamic_security_revision: None,
                verdicts: Vec::new(),
                username_verified: false,
                iot_authorization: None,
            };
            let ClaimResult::Accepted(publisher, false) =
                broker.claim(&security, claim("pub"), None).await.unwrap()
            else {
                panic!("publisher claim failed")
            };
            let ClaimResult::Accepted(subscriber, false) =
                broker.claim(&security, claim("sub"), None).await.unwrap()
            else {
                panic!("subscriber claim failed")
            };
            let subscription =
                crate::state::SubscriptionRequest::legacy(("a/1".into(), QoS::AtLeastOnce));
            assert!(matches!(
                broker
                    .act(
                        &subscriber,
                        Operation::Subscribe(vec![subscription], broker.now()),
                    )
                    .await
                    .unwrap(),
                Reply::Subscribed(_)
            ));
            assert!(broker.can_pipeline(&publisher));
            assert!(!broker.can_pipeline(&subscriber));
            let publish = |id, topic: &str, payload| {
                Publication::legacy(
                    mqx_codec::Publish {
                        dup: false,
                        qos: QoS::AtLeastOnce,
                        retain: false,
                        topic: topic.into(),
                        packet_id: PacketId::new(id),
                        payload: Bytes::from_static(payload),
                    },
                    broker.now(),
                )
            };
            assert_eq!(
                broker
                    .receive_many(
                        &publisher,
                        vec![
                            publish(1, "a/1", b"one"),
                            publish(2, "a/2", b"miss"),
                            publish(3, "a/1", b"three"),
                        ],
                        false,
                    )
                    .await
                    .unwrap(),
                [
                    Reply::PublishReason(R::SUCCESS.0),
                    Reply::PublishReason(R::NO_MATCHING_SUBSCRIBERS.0),
                    Reply::PublishReason(R::SUCCESS.0),
                ]
            );
            for (mid, payload) in [(1, &b"one"[..]), (2, &b"three"[..])] {
                assert!(matches!(
                    broker.next_outbound(&subscriber).await.unwrap(),
                    Some(Outbound::Publish { delivery, id: Some(id), dup: false })
                        if id.get() == mid && delivery.message.payload.as_ref() == payload
                ));
            }
            assert!(matches!(
                broker.claim(&security, claim("pub"), None).await.unwrap(),
                ClaimResult::Accepted(_, _)
            ));
            assert_eq!(
                broker
                    .receive_many(
                        &publisher,
                        vec![publish(4, "a/1", b"old"), publish(5, "a/1", b"old")],
                        false,
                    )
                    .await
                    .unwrap(),
                [Reply::Stale]
            );
            assert!(broker.next_outbound(&subscriber).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn durable_ack_prefix_stops_at_unsent_reservations_with_a_full_window() {
        use crate::{inbox::Ack, state::SubscriptionRequest};

        let storage = tempfile::tempdir_in(".").unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut cluster = ClusterConfig::new(
            1,
            address,
            BTreeMap::from([(1, address)]),
            storage.path().join("node"),
            mqx_cluster::ClusterSecurity::InsecurePlaintext,
        );
        cluster.storage_reserve = Some(0);
        let broker = Broker::clustered(
            BrokerConfig {
                max_inflight_messages: 3,
                ..BrokerConfig::default()
            },
            cluster,
        )
        .await
        .unwrap();
        let security = SecurityHandle::default();
        let claim = |id: &str, clean_start| Claim {
            publisher: Publisher {
                id: Arc::from(id),
                username: None,
                security: 0,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            clean_start,
            bridge: false,
            max_qos: QoS::ExactlyOnce,
            will: None,
            v5: None,
            now: Duration::ZERO,
            internal_bridge: None,
            dynamic_security_revision: None,
            verdicts: Vec::new(),
            username_verified: false,
            iot_authorization: None,
        };
        let ClaimResult::Accepted(sink, false) = broker
            .claim(&security, claim("sink", false), None)
            .await
            .unwrap()
        else {
            panic!("persistent subscriber claim failed")
        };
        let ClaimResult::Accepted(source, false) = broker
            .claim(&security, claim("source", true), None)
            .await
            .unwrap()
        else {
            panic!("publisher claim failed")
        };
        let mid = |id| PacketId::new(id).unwrap();
        let subscription = SubscriptionRequest::legacy(("queue".into(), QoS::AtLeastOnce));
        broker
            .act(
                &sink,
                Operation::Subscribe(vec![subscription], broker.now()),
            )
            .await
            .unwrap();
        let publications = (1..=6)
            .map(|id| {
                Publication::legacy(
                    mqx_codec::Publish {
                        dup: false,
                        qos: QoS::AtLeastOnce,
                        retain: false,
                        topic: "queue".into(),
                        packet_id: Some(mid(id)),
                        payload: Bytes::from_static(b"message"),
                    },
                    broker.now(),
                )
            })
            .collect();
        assert_eq!(
            broker
                .receive_many(&source, publications, false)
                .await
                .unwrap(),
            vec![Reply::PublishReason(R::SUCCESS.0); 6]
        );

        let ids = [1, 2, 3, 4].map(mid);
        // Model a completed socket write of each popped packet. The third
        // reservation is still waiting in the outbox, and the fourth is queued.
        assert!(matches!(
            broker.next_outbound(&sink).await.unwrap(),
            Some(Outbound::Publish { id: Some(id), dup: false, .. }) if id == mid(1)
        ));
        assert_eq!(broker.ack_prefix(&sink, &ids, 0).await.unwrap(), None);
        assert!(sink.pop_reserved_if(|_| false).unwrap().is_none());
        assert!(matches!(
            sink.pop_reserved_if(|_| true).unwrap(),
            Some(Outbound::Publish { id: Some(id), dup: false, .. }) if id == mid(2)
        ));
        assert_eq!(
            broker.ack_prefix(&sink, &ids, 0).await.unwrap(),
            Some((2, Reply::NoChange))
        );
        // Both ACKs promoted and reserved a successor in their own apply
        // steps, without removing the older reservation from the outbox.
        let reserved: Vec<_> = sink
            .outbox
            .lock()
            .unwrap()
            .packets
            .iter()
            .map(|packet| match packet {
                Outbound::Publish { id: Some(id), .. } => id.get(),
                _ => panic!("expected a QoS 1 reservation"),
            })
            .collect();
        assert_eq!(reserved, [3, 4, 5]);

        let ClaimResult::Accepted(resumed, true) = broker
            .claim(&security, claim("sink", false), None)
            .await
            .unwrap()
        else {
            panic!("subscriber must resume its session")
        };
        assert!(sink.pop_reserved().unwrap().is_none());
        for expected in 3..=5 {
            assert!(matches!(
                broker.next_outbound(&resumed).await.unwrap(),
                Some(Outbound::Publish { id: Some(id), dup: true, .. }) if id == mid(expected)
            ));
            assert_eq!(
                resumed.outbox.lock().unwrap().packets.len(),
                usize::from(5 - expected)
            );
        }
        assert!(broker.next_outbound(&resumed).await.unwrap().is_none());
        broker
            .act(&resumed, Operation::Ack(mid(3), Ack::Acknowledged))
            .await
            .unwrap();
        assert!(matches!(
            broker.next_outbound(&resumed).await.unwrap(),
            Some(Outbound::Publish { id: Some(id), dup: false, .. }) if id == mid(6)
        ));
        broker.shutdown_cluster().await.unwrap();
    }

    #[tokio::test]
    async fn mesh_publish_batch_preserves_order_across_retained_and_control() {
        use crate::control::{RESPONSE_TOPIC, TOPIC};

        let storage = tempfile::tempdir().unwrap();
        let sockets = [1, 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let peers: BTreeMap<_, _> = (1..=2)
            .zip(sockets.iter().map(|socket| socket.local_addr().unwrap()))
            .collect();
        let config = |node| {
            let mut config = ClusterConfig::new(
                node,
                peers[&node],
                peers.clone(),
                storage.path().join(node.to_string()),
                mqx_cluster::ClusterSecurity::InsecurePlaintext,
            );
            config.storage_reserve = Some(0);
            config
        };
        drop(sockets);
        let (origin, remote) = tokio::join!(
            Broker::clustered(BrokerConfig::default(), config(1)),
            Broker::clustered(BrokerConfig::default(), config(2)),
        );
        let (origin, remote) = (origin.unwrap(), remote.unwrap());
        wait_for_cluster_ready([&origin, &remote]).await;
        origin.register_control_api(crate::ControlInventory::new(Vec::new(), &[]));

        let security = SecurityHandle::default();
        let claim = |id: &str| Claim {
            publisher: Publisher {
                id: Arc::from(id),
                username: None,
                security: 0,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            clean_start: true,
            bridge: false,
            max_qos: QoS::ExactlyOnce,
            will: None,
            v5: None,
            now: Duration::ZERO,
            internal_bridge: None,
            dynamic_security_revision: None,
            verdicts: Vec::new(),
            username_verified: false,
            iot_authorization: None,
        };
        let ClaimResult::Accepted(publisher, false) =
            origin.claim(&security, claim("pub"), None).await.unwrap()
        else {
            panic!("publisher claim failed");
        };
        let ClaimResult::Accepted(subscriber, false) =
            remote.claim(&security, claim("sub"), None).await.unwrap()
        else {
            panic!("subscriber claim failed");
        };
        // Both replicas estimate time from the leader's replicated anchor.
        assert!(origin.now().abs_diff(remote.now()) < CLOCK_REFRESH);
        let filters = ["order", RESPONSE_TOPIC]
            .into_iter()
            .map(|topic| {
                crate::state::SubscriptionRequest::legacy((topic.into(), QoS::AtLeastOnce))
            })
            .collect();
        assert!(matches!(
            remote
                .act(&subscriber, Operation::Subscribe(filters, remote.now()))
                .await
                .unwrap(),
            Reply::Subscribed(_)
        ));
        assert!(origin.can_pipeline(&publisher));

        let now = origin.now();
        let publish = |id, topic: &str, payload, retain| {
            Publication::legacy(
                mqx_codec::Publish {
                    dup: false,
                    qos: QoS::AtLeastOnce,
                    retain,
                    topic: topic.into(),
                    packet_id: PacketId::new(id),
                    payload: Bytes::from_static(payload),
                },
                now,
            )
        };
        let publications = vec![
            publish(1, "order", b"1", false),
            publish(2, "order", b"2", false),
            publish(3, "order", b"3", true),
            publish(4, "order", b"4", false),
            publish(5, "order", b"5", false),
            publish(
                6,
                TOPIC,
                br#"{"commands":[{"command":"listListeners"}]}"#,
                false,
            ),
            publish(7, "order", b"7", false),
            publish(8, "order", b"8", false),
        ];
        let Log::Replicated(log) = &origin.0.log else {
            unreachable!()
        };
        let (_, route) = log.plan(&publisher, &publications[0], true).unwrap();
        assert_eq!(route.sole_peer(log.owner.node), Some(2));
        let ok = Reply::PublishReason(R::SUCCESS.0);
        assert_eq!(
            origin
                .receive_many(&publisher, publications, false)
                .await
                .unwrap(),
            [
                ok.clone(),
                ok.clone(),
                ok.clone(),
                ok.clone(),
                ok.clone(),
                Reply::ControlAccepted { changed: false },
                ok.clone(),
                ok,
            ]
        );
        let payloads: [&[u8]; 8] = [b"1", b"2", b"3", b"4", b"5", b"", b"7", b"8"];
        for expected in payloads {
            let Some(Outbound::Publish { delivery, .. }) =
                remote.next_outbound(&subscriber).await.unwrap()
            else {
                panic!("missing delivery after confirmed mesh burst");
            };
            if expected.is_empty() {
                assert_eq!(delivery.message.topic.as_ref(), RESPONSE_TOPIC);
            } else {
                assert_eq!(delivery.message.topic.as_ref(), "order");
                assert_eq!(delivery.message.payload.as_ref(), expected);
            }
        }
        assert!(remote.next_outbound(&subscriber).await.unwrap().is_none());
        let (origin, remote) = tokio::join!(origin.shutdown_cluster(), remote.shutdown_cluster());
        origin.unwrap();
        remote.unwrap();
    }

    #[tokio::test]
    async fn routing_fences_overlap_and_wait_for_every_live_peer() {
        const INDEX: u64 = 42;
        let storage = tempfile::tempdir().unwrap();
        let sockets = [1, 2, 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let peers: BTreeMap<_, _> = (1..=3)
            .zip(sockets.iter().map(|socket| socket.local_addr().unwrap()))
            .collect();
        let config = |id| {
            let mut config = ClusterConfig::new(
                id,
                peers[&id],
                peers.clone(),
                storage.path().join(id.to_string()),
                mqx_cluster::ClusterSecurity::InsecurePlaintext,
            );
            config.storage_reserve = Some(0);
            config
        };
        let machine = |node| {
            let config = Arc::new(BrokerConfig::default());
            Machine {
                state: State::new(config.clone()),
                config: Arc::new(ConfigCell::new(config)),
                owner: Owner {
                    node,
                    incarnation: new_token().unwrap(),
                },
                runtime: Arc::default(),
                applied: watch::Sender::new(0),
                clock: watch::Sender::new(None),
            }
        };
        drop(sockets);
        let (broker, first, last) = tokio::join!(
            Broker::clustered(BrokerConfig::default(), config(1)),
            Cluster::start(config(2), machine(2)),
            Cluster::start(config(3), machine(3)),
        );
        let (broker, first, last) = (broker.unwrap(), first.unwrap(), last.unwrap());
        let Log::Replicated(log) = &broker.0.log else {
            unreachable!()
        };
        let arrived = Arc::new(tokio::sync::Barrier::new(3));
        let release_first = Arc::new(Notify::new());
        let release_last = Arc::new(Notify::new());
        for (peer, release) in [(&first, &release_first), (&last, &release_last)] {
            let arrived = arrived.clone();
            let release = release.clone();
            peer.mesh()
                .register_handler(move |from, body| {
                    let arrived = arrived.clone();
                    let release = release.clone();
                    async move {
                        assert_eq!(from, 1);
                        match rmp_serde::from_slice(&body).unwrap() {
                            fast::Request::Fence(INDEX) => {
                                arrived.wait().await;
                                release.notified().await;
                            }
                            fast::Request::SysSample => {}
                            _ => panic!("unexpected mesh request"),
                        }
                        Ok(Bytes::new())
                    }
                })
                .unwrap();
        }

        let raft = log.cluster.raft().unwrap();
        let mut events = raft.subscribe_node_events();
        tokio::time::timeout(Duration::from_secs(20), async {
            while [2, 3]
                .into_iter()
                .any(|node| log.cluster.voter_status(node) != Some(NodeStatus::Alive))
            {
                events.recv().await.unwrap();
            }
        })
        .await
        .expect("both remote voters must become live");

        let mut fence = std::pin::pin!(log.fence_peers(INDEX));
        tokio::select! {
            result = &mut fence => panic!("fence finished without overlapping requests: {result:?}"),
            _ = arrived.wait() => {}
        }

        // A later request along the same ordered mesh lane proves that the
        // first fence response has reached this node. The other peer is held.
        release_first.notify_one();
        let marker = ReplicatedLog::encode_mesh_request(&fast::Request::SysSample).unwrap();
        tokio::select! {
            biased;
            result = &mut fence => panic!("fence finished before the last live peer: {result:?}"),
            result = raft.mesh().request(2, marker) => { result.unwrap(); }
        }
        assert!(futures_util::poll!(&mut fence).is_pending());
        release_last.notify_one();
        fence.await.unwrap();

        let (local, first, last) =
            tokio::join!(broker.shutdown_cluster(), first.shutdown(), last.shutdown());
        local.unwrap();
        first.unwrap();
        last.unwrap();
    }

    #[tokio::test]
    async fn an_expired_mqtt5_session_cannot_block_cluster_admission() {
        let storage = tempfile::tempdir().unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut cluster = ClusterConfig::new(
            1,
            address,
            BTreeMap::from([(1, address)]),
            storage.path().join("node"),
            mqx_cluster::ClusterSecurity::InsecurePlaintext,
        );
        cluster.storage_reserve = Some(0);
        let broker = Broker::clustered(
            BrokerConfig {
                global_max_clients: 1,
                ..BrokerConfig::default()
            },
            cluster,
        )
        .await
        .unwrap();
        let security = SecurityHandle::default();
        let claim = |id: &str| Claim {
            publisher: Publisher {
                id: Arc::from(id),
                username: None,
                security: 0,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            clean_start: true,
            bridge: false,
            max_qos: QoS::ExactlyOnce,
            will: None,
            v5: Some(SessionSettings {
                session_expiry: 1,
                receive_maximum: None,
                will_delay: 0,
                will_expiry: 0,
                will_properties: Vec::new(),
            }),
            now: Duration::ZERO,
            internal_bridge: None,
            dynamic_security_revision: None,
            verdicts: Vec::new(),
            username_verified: false,
            iot_authorization: None,
        };
        let ClaimResult::Accepted(old, false) = broker
            .claim(&security, claim("offline"), None)
            .await
            .unwrap()
        else {
            panic!("the original client should be admitted");
        };
        assert!(matches!(
            broker.claim(&security, claim("new"), None).await.unwrap(),
            ClaimResult::Full
        ));

        // Isolate admission from the maintenance ticker and commit a
        // disconnect whose MQTT 5 expiry deadline has passed.
        broker.shutdown();
        broker.0.shutdown.closed().await;
        let Log::Replicated(log) = &broker.0.log else {
            unreachable!();
        };
        log.submit(Command::Act(
            old.lease.clone(),
            Operation::Disconnect {
                graceful: true,
                now: broker.now().saturating_sub(Duration::from_secs(3)),
                expiry: None,
            },
        ))
        .await
        .unwrap();
        assert_eq!(broker.metrics().sessions, 1);
        assert!(matches!(
            broker.claim(&security, claim("new"), None).await.unwrap(),
            ClaimResult::Accepted(_, false)
        ));
        broker.shutdown_cluster().await.unwrap();
    }
}
