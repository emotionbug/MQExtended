//! Deterministic metadata and persistent inbox commands. Transport and clocks
//! are outside the log; command inputs carry the observed time and ACL data.

mod control;
mod dynamic_security;
mod external;
mod iot;
mod iot_authorizer;
mod iot_connections;
mod iot_lifecycle;
mod iot_logging;
mod iot_provisioning;
mod persistence;
pub(crate) mod rows;
mod telemetry;
pub(crate) use control::{BrokerControl, ControlResponse};
pub(crate) use dynamic_security::DynamicControl;
use dynamic_security::DynamicPolicy;
use external::{
    AclDecision, PendingCheck, PendingDelivery, PendingSessions, PinnedVerdicts, VerdictCache,
    VerdictContext,
};
pub(crate) use external::{
    CheckStep, ExternalPlugins, ResolvedVerdict, SubscribeCheck, VerdictKey, VerdictRequest,
    VerdictTarget,
};
pub use iot_authorizer::IotAuthorization;
pub(crate) use iot_lifecycle::{LifecycleConnect, LifecycleEnd};
pub(crate) use telemetry::Store;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hash::RandomState,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use hashlink::LinkedHashMap;
use mqx_auth::{Access, AclFile, DynamicSecurity};
use mqx_codec::{LastWill, PacketId, Publish, QoS, SubscribeReturnCode, v5::ReasonCode as R};
use mqx_topic::{SubscriptionIndex, validate_topic_filter};
use serde::{Deserialize, Serialize};

use crate::{
    BrokerConfig, ReloadableLimits,
    inbox::{
        Ack, Delivery, Inbox, Message, Offer, OfflineQueue, Outbound, OutboundPrefix,
        PublishProperty, Publisher, Receive, queue_expiry_tick, queue_message_expiry, trim_queue,
    },
    iot::{self as aws, MqttScope},
    persistence::PendingImport,
    retained::{Retained, RetainedVisit},
    sys::{Metric, Sampler, Tick, Values},
};

pub(crate) type Epoch = u64;
pub(crate) type ClaimToken = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Owner {
    pub(crate) node: u64,
    pub(crate) incarnation: [u8; 16],
}

impl Owner {
    pub(crate) const LOCAL: Self = Self {
        node: 0,
        incarnation: [0; 16],
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Lease {
    pub(crate) id: Arc<str>,
    pub(crate) epoch: Epoch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum Command {
    SetAcl {
        security: u64,
        text: Option<Bytes>,
        initial: bool,
    },
    Boot {
        owner: Owner,
        previous: Option<[u8; 16]>,
        now: Duration,
    },
    Claim {
        owner: Owner,
        token: ClaimToken,
        request: Claim,
    },
    Act(Lease, Operation),
    // A standalone broker expires state from its own clock, without a database.
    #[serde(skip)]
    Expire(Duration),
    Batch(Vec<BatchEntry>),
    // Pipelined data-plane mutations can reserve ready packets during apply.
    EagerBatch(Vec<BatchEntry>),
    Sys(Tick),
    SysLog {
        topic: Box<str>,
        payload: Bytes,
        now: Duration,
    },
    ImportPersistence {
        offset: usize,
        bytes: Bytes,
        finish: Option<Duration>,
        now: Duration,
    },
    InitDynamicSecurity(Arc<DynamicSecurity>),
    DynamicSecurityControl(DynamicControl),
    BrokerControl(BrokerControl),
    ReloadLimits(ReloadableLimits),
    ResolveVerdicts {
        now: Duration,
        target: VerdictTarget,
        verdicts: Vec<ResolvedVerdict>,
    },
    StoragePressure {
        node: u64,
        active: bool,
    },
    // An explicit predecessor makes retries and ticks proposed from a stale anchor inert.
    AdvanceClock {
        previous: Option<Duration>,
        now: Duration,
    },
    Iot(Box<mqx_iot::Request>, Option<String>),
    IotComplete {
        id: u64,
        region: String,
        account: String,
    },
    IotTransientAck(Lease, [u8; 16]),
    IotConnectFailed {
        id: Arc<str>,
        target: Arc<str>,
        event: Box<LifecycleConnect>,
        now: Duration,
    },
    IotAuthorizerPublish(Box<mqx_iot::Request>, Box<IotAuthorization>),
    IotProvisionAdmin(Box<mqx_iot::provisioning::Admin>, Option<String>),
    IotProvisionDevice(
        Lease,
        [u8; 16],
        Box<mqx_iot::provisioning::Device>,
        Duration,
    ),
    IotLogging(
        Box<mqx_iot::logging::Control>,
        Option<Box<mqx_iot::logging::Sink>>,
        Option<String>,
    ),
    IotJitr(
        Box<mqx_iot::certificates::jitr::Attempt>,
        Option<Box<mqx_iot::domains::Binding>>,
        Duration,
    ),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum BatchEntry {
    Claim {
        owner: Owner,
        token: ClaimToken,
        // Keep data-plane batches compact. Box is transparent in the WAL.
        request: Box<Claim>,
    },
    Act(Mutations),
}

impl BatchEntry {
    pub(crate) fn needs_fence(&self) -> bool {
        matches!(self, Self::Act(entry) if entry.operations.iter().any(Operation::needs_fence))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Mutations {
    pub(crate) lease: Lease,
    pub(crate) operations: Vec<Operation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Claim {
    pub(crate) publisher: Publisher,
    pub(crate) clean_start: bool,
    pub(crate) bridge: bool,
    pub(crate) max_qos: QoS,
    pub(crate) will: Option<LastWill>,
    pub(crate) v5: Option<SessionSettings>,
    pub(crate) now: Duration,
    // Only local bridge claims carry this identity. Keep it out of the inline
    // MQTT claim so ordinary entries in a mixed proposal batch stay small.
    pub(crate) internal_bridge: Option<Box<BridgeState>>,
    pub(crate) dynamic_security_revision: Option<u64>,
    pub(crate) verdicts: Vec<ResolvedVerdict>,
    pub(crate) username_verified: bool,
    pub(crate) iot_authorization: Option<Box<IotAuthorization>>,
}

impl Claim {
    pub(crate) fn local_inbox(&self) -> bool {
        self.clean_start && self.v5.as_ref().is_none_or(|v5| v5.session_expiry == 0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionSettings {
    pub(crate) session_expiry: u32,
    pub(crate) receive_maximum: Option<u16>,
    pub(crate) will_delay: u32,
    pub(crate) will_expiry: u32,
    pub(crate) will_properties: Vec<PublishProperty>,
}

impl SessionSettings {
    pub(crate) fn outgoing_maximum(&self, config: &BrokerConfig) -> u16 {
        self.receive_maximum
            .unwrap_or_else(|| config.max_inflight_messages.try_into().unwrap_or(u16::MAX))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SubscriptionRequest {
    pub(crate) filter: String,
    pub(crate) qos: QoS,
    pub(crate) no_local: bool,
    pub(crate) retain_as_published: bool,
    pub(crate) retain_handling: u8,
    pub(crate) identifier: u32,
}

impl SubscriptionRequest {
    pub(crate) fn legacy((filter, qos): (String, QoS)) -> Self {
        Self {
            filter,
            qos,
            no_local: false,
            retain_as_published: false,
            retain_handling: 0,
            identifier: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Publication {
    pub(crate) packet: Publish,
    pub(crate) properties: Vec<PublishProperty>,
    pub(crate) expires: Option<Duration>,
    pub(crate) now: Duration,
}

impl Publication {
    pub(crate) fn legacy(packet: Publish, now: Duration) -> Self {
        Self {
            packet,
            properties: Vec::new(),
            expires: None,
            now,
        }
    }

    // plugins/sparkplug-aware/on_message.c: plugin__message_in_callback.
    pub(crate) fn sparkplug_birth(&self) -> bool {
        let topic = self.packet.topic.as_str();
        topic.len() <= usize::from(u16::MAX) - Message::CERTIFICATE_PREFIX.len()
            && topic.starts_with("spBv1.0/")
            && (mqx_topic::matches("spBv1.0/+/NBIRTH/+", topic) == Ok(true)
                || mqx_topic::matches("spBv1.0/+/DBIRTH/+/+", topic) == Ok(true))
    }

    pub(crate) fn into_message(self, source: Publisher) -> Arc<Message> {
        Message {
            publication_id: Default::default(),
            source,
            topic: self.packet.topic.into_boxed_str(),
            payload: self.packet.payload,
            qos: self.packet.qos,
            retain: self.packet.retain,
            properties: self.properties,
            expires: self.expires,
            broker_expires: None,
        }
        .published(self.now)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum Operation {
    Disconnect {
        graceful: bool,
        now: Duration,
        expiry: Option<u32>,
    },
    Subscribe(Vec<SubscriptionRequest>, Duration),
    Unsubscribe(Vec<String>),
    Receive(Publication),
    Release(PacketId, Duration),
    Forward(Arc<Message>, Duration),
    Ack(PacketId, Ack),
    NextOutbound(Duration),
    /// Local transient incoming state cannot influence this particular QoS 1.
    ReceiveAdmitted(Publication),
    ReserveOutbound(Duration),
    BridgePrepare {
        filters: Vec<SubscriptionRequest>,
        will: Option<LastWill>,
        max_qos: QoS,
        clean_incoming: bool,
        receive_maximum: Option<u16>,
        now: Duration,
    },
    BridgeOnline {
        max_qos: QoS,
        receive_maximum: Option<u16>,
        now: Duration,
    },
    BridgeOffline {
        now: Duration,
        graceful: bool,
    },
    BridgeNotify(Publication),
    BridgeMid,
    BridgeRemove,
    ReceiveBirth {
        publication: Publication,
        admitted_local: bool,
    },
    // Local nontrivial QoS 1 admission completes after the ACL decision.
    ForwardBirth {
        message: Arc<Message>,
        now: Duration,
        admitted: bool,
    },
    // Apply new send limits after a bridge is already online.
    BridgeConnack {
        max_qos: QoS,
        receive_maximum: Option<u16>,
    },
    Authorize(Vec<ResolvedVerdict>),
    ReserveOutboundPrefix(OutboundPrefix),
    BridgeReleaseMid(PacketId),
    IotReceive(Publication, bool, Box<MqttScope>),
    IotForward(Arc<Message>, Duration, Box<MqttScope>),
    IotLifecycleConnected(Box<LifecycleConnect>, Duration),
    IotLifecycleDisconnect {
        graceful: bool,
        now: Duration,
        expiry: Option<u32>,
        reason: LifecycleEnd,
    },
    IotLifecycleUnsubscribe(Vec<String>, Duration),
}

impl Operation {
    pub(crate) fn receive(publication: Publication, admitted_local: bool, birth: bool) -> Self {
        if birth {
            Self::ReceiveBirth {
                publication,
                admitted_local,
            }
        } else if admitted_local {
            Self::ReceiveAdmitted(publication)
        } else {
            Self::Receive(publication)
        }
    }

    pub(crate) fn needs_fence(&self) -> bool {
        matches!(
            self,
            Self::Subscribe(..)
                | Self::Unsubscribe(_)
                | Self::IotLifecycleUnsubscribe(..)
                | Self::BridgePrepare { .. }
                | Self::BridgeRemove
                | Self::IotReceive(..)
                | Self::IotForward(..)
        )
    }

    fn verdict_time(&self) -> Option<Duration> {
        match self {
            Self::Receive(publication)
            | Self::ReceiveAdmitted(publication)
            | Self::ReceiveBirth { publication, .. }
            | Self::IotReceive(publication, ..)
            | Self::BridgeNotify(publication) => Some(publication.now),
            Self::Disconnect { now, .. }
            | Self::IotLifecycleConnected(_, now)
            | Self::IotLifecycleDisconnect { now, .. }
            | Self::IotLifecycleUnsubscribe(_, now)
            | Self::Subscribe(_, now)
            | Self::Forward(_, now)
            | Self::IotForward(_, now, _)
            | Self::ForwardBirth { now, .. }
            | Self::Release(_, now)
            | Self::BridgePrepare { now, .. }
            | Self::BridgeOffline { now, .. } => Some(*now),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Reply {
    NoChange,
    Stale,
    Full,
    InvalidAcl,
    ProtocolError,
    Claimed { lease: Lease, present: bool },
    Subscribed(Vec<SubscribeReturnCode>),
    ReceiveLocal(Option<Arc<Message>>, u8),
    LocalInbox,
    Outbound(Option<Outbound>),
    PublishReason(u8),
    Unsubscribed(Vec<u8>),
    Batched(Vec<Vec<Reply>>),
    OutboundReserved,
    BridgeMid(PacketId),
    PersistenceImported,
    PersistenceStaged,
    InvalidPersistence,
    DynamicSecurityInitialized,
    DynamicSecurityChanged,
    ControlAccepted { changed: bool },
    ExternalAclError,
    RetainedAclError,
    StoragePressure,
    Iot(Box<mqx_iot::Response>),
    Unauthorized,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Effect {
    Attach {
        owner: Owner,
        token: ClaimToken,
        lease: Lease,
    },
    Deliver {
        owner: Epoch,
        packet: Delivery,
    },
    Ready(Lease),
    Takeover(Epoch),
    Expired(Arc<str>),
    QueueFull(Arc<str>),
    ReservedOutbound {
        owner: Epoch,
        packet: Outbound,
    },
    Kick(Epoch),
    BridgeOffline(Epoch),
    BridgeQueued {
        owner: Epoch,
        pending: usize,
    },
    NeedVerdicts {
        target: VerdictTarget,
        keys: Vec<VerdictKey>,
    },
    IotDirect {
        owner: Epoch,
        packet: Delivery,
    },
    IotDirectAck([u8; 16]),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) reply: Reply,
    pub(crate) effects: Vec<Effect>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct State {
    #[serde(skip)]
    config: Arc<BrokerConfig>,
    #[serde(skip)]
    startup_config: Arc<BrokerConfig>,
    #[serde(skip)]
    acls: BTreeMap<u64, Arc<AclFile>>,
    acl_text: rows::Tracked<BTreeMap<u64, Option<Bytes>>>,
    pub(crate) applied: u64,
    nodes: BTreeMap<u64, NodeIdentity>,
    last_epoch: Epoch,
    last_message: u64,
    #[serde(skip)]
    last_publication: u64,
    sessions: rows::Sessions,
    #[serde(skip)]
    filter_changes: rows::FilterChanges,
    #[serde(skip)]
    active_nodes: BTreeMap<u64, BTreeSet<Arc<str>>>,
    #[serde(skip)]
    active_users: BTreeMap<Arc<str>, BTreeSet<Arc<str>>>,
    #[serde(skip)]
    bridges: BTreeMap<Arc<str>, Arc<str>>,
    #[serde(skip)]
    normal: SubscriptionIndex<Arc<str>, Subscription>,
    #[serde(skip)]
    shared: SubscriptionIndex<Arc<str>, SharedKey>,
    last_subscription: u64,
    groups: BTreeMap<SharedKey, SharedGroup>,
    #[serde(skip)]
    subscriptions: [usize; 2],
    retained: Retained,
    expirations: BTreeMap<(Duration, Epoch), Arc<str>>,
    wills: BTreeMap<(Duration, Epoch), Arc<str>>,
    #[serde(skip)]
    dollar_roots: BTreeMap<Arc<str>, usize>,
    retain_sweep: Option<Duration>,
    #[serde(skip)]
    session_expirations: u64,
    #[serde(skip)]
    retained_expirations: u64,
    pub(crate) sys: Sampler,
    sys_counters: Values,
    #[serde(skip)]
    pub(crate) persistence_changes: u64,
    pending_import: Option<PendingImport>,
    dynamic_security: rows::Tracked<Option<DynamicPolicy>>,
    limits: Option<ReloadableLimits>,
    verdicts: rows::Tracked<VerdictCache>,
    pending_wills: rows::Tracked<PendingWills>,
    #[serde(skip)]
    pending_sessions: PendingSessions,
    #[serde(skip)]
    external_plugins: ExternalPlugins,
    pub(crate) storage_pressure: BTreeSet<u64>,
    queue_expiry: QueueExpiry,
    pub(crate) clock: Option<Duration>,
    clock_pending_losses: BTreeSet<u64>,
    pub(crate) iot: rows::Tracked<Option<Box<mqx_iot::Store>>>,
    iot_connections: rows::Tracked<Option<Box<iot_connections::ConnectionHistory>>>,
    iot_lifecycle: rows::Tracked<BTreeMap<Epoch, iot_lifecycle::LifecycleSession>>,
    last_iot_epoch: Epoch,
    iot_authorizers: rows::Tracked<Option<Box<iot_authorizer::Grants>>>,
}

// Limit the number of SQL inboxes a maintenance tick can bring back at once.
const QUEUE_SWEEP_BATCH: usize = 32;

#[derive(Debug, Default, Serialize, Deserialize)]
struct QueueExpiry {
    #[serde(skip)]
    resident: BTreeMap<Arc<str>, (usize, u64)>,
    #[serde(skip)]
    parked: (usize, u64),
    #[serde(skip)]
    messages: usize,
    #[serde(skip)]
    bytes: u64,
    #[serde(skip)]
    sessions: BTreeMap<Arc<str>, Duration>,
    #[serde(skip)]
    deadlines: BTreeSet<(Duration, Arc<str>)>,
    at: Option<Duration>,
}

impl QueueExpiry {
    fn with_wills(wills: &PendingWills) -> Self {
        Self {
            messages: wills.ordered.len(),
            bytes: wills
                .ordered
                .values()
                .map(|will| will.packet.payload.len() as u64)
                .sum(),
            ..Self::default()
        }
    }

    fn accepts(&self, config: &BrokerConfig, size: usize) -> bool {
        Self::fits(config.storage, self.messages, self.bytes, size)
    }

    fn fits(limits: crate::StorageLimits, messages: usize, bytes: u64, size: usize) -> bool {
        (limits.global_max_queued_messages == 0 || messages < limits.global_max_queued_messages)
            && (limits.global_max_queued_bytes == 0
                || bytes.saturating_add(size as u64) <= limits.global_max_queued_bytes)
    }

    // Only resident queues need to be visited when counting shared messages.
    // The global admission limits still include every parked delivery.
    fn replace_parked(&mut self, old: (usize, u64), new: (usize, u64)) {
        self.parked.0 = self.parked.0 - old.0 + new.0;
        self.parked.1 = self.parked.1 - old.1 + new.1;
        self.messages = self.messages - old.0 + new.0;
        self.bytes = self.bytes - old.1 + new.1;
    }

    fn restore(&mut self, session: &mut Session) {
        session.rebuild_pending_index();
        if let Some(inbox) = &session.inbox {
            self.replace_parked((0, 0), inbox.parked_usage());
        }
        self.update(session);
    }

    fn update(&mut self, session: &Session) {
        let id = &session.publisher.id;
        let (count, bytes) = session.inbox.as_ref().map_or((0, 0), Inbox::resident_usage);
        let usage = (
            count + session.pending.len(),
            bytes + session.pending_bytes as u64,
        );
        let old = self.resident.get(id).copied().unwrap_or_default();
        if usage != old {
            self.messages = self.messages - old.0 + usage.0;
            self.bytes = self.bytes - old.1 + usage.1;
            if usage.0 == 0 {
                self.resident.remove(id);
            } else {
                self.resident.insert(id.clone(), usage);
            }
        }
        let at = session
            .inbox
            .as_ref()
            .and_then(Inbox::next_expiry)
            .into_iter()
            .chain(session.next_pending_expiry())
            .min();
        if self.sessions.get(id).copied() == at {
            return;
        }
        if let Some(at) = at {
            if let Some(old) = self.sessions.insert(id.clone(), at) {
                let removed = self.deadlines.remove(&(old, id.clone()));
                debug_assert!(removed, "scheduled session must have its old deadline");
            }
            self.deadlines.insert((at, id.clone()));
            let tick = queue_expiry_tick(at);
            self.at = Some(self.at.map_or(tick, |previous| previous.min(tick)));
        } else {
            self.unschedule(id);
        }
    }

    fn remove(&mut self, session: &Session) {
        let id = &session.publisher.id;
        if let Some(inbox) = &session.inbox {
            self.replace_parked(inbox.parked_usage(), (0, 0));
        }
        if let Some((count, bytes)) = self.resident.remove(id) {
            self.messages -= count;
            self.bytes -= bytes;
        }
        self.unschedule(id);
    }

    fn unschedule(&mut self, id: &str) {
        if let Some((id, at)) = self.sessions.remove_entry(id) {
            let removed = self.deadlines.remove(&(at, id));
            debug_assert!(removed, "scheduled session must have a deadline");
        }
        if self.sessions.is_empty() {
            self.at = None;
        }
    }

    fn take_due(&mut self, now: Duration) -> BTreeSet<Arc<str>> {
        // Process due sessions in client ID order, as in the full sweep.
        let mut due = BTreeSet::new();
        while due.len() < QUEUE_SWEEP_BATCH
            && self.deadlines.first().is_some_and(|(at, _)| *at <= now)
        {
            let Some((at, id)) = self.deadlines.pop_first() else {
                debug_assert!(false, "due deadline must still be present");
                break;
            };
            if self.sessions.get(&id) == Some(&at) {
                self.sessions.remove(&id);
                due.insert(id);
            } else {
                debug_assert!(false, "deadline must match its tracked session");
            }
        }
        self.at = self.deadlines.first().map(|(at, _)| {
            if *at <= now {
                now
            } else {
                queue_expiry_tick(*at)
            }
        });
        due
    }
}

// B-tree slots reserve a full Session even when there is no Will or bridge.
// Box these optional values without adding indirection to the inbox hot path.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Session {
    publisher: Publisher,
    epoch: Epoch,
    owner: Option<Owner>,
    bridge: bool,
    max_qos: QoS,
    inbox: Option<Inbox>,
    filters: BTreeMap<Arc<str>, IndexedSubscription>,
    will: Option<Box<LastWill>>,
    expires: Option<Duration>,
    v5: Option<SessionSettings>,
    will_at: Option<Duration>,
    internal_bridge: Option<Box<BridgeState>>,
    #[serde(skip)]
    clean_start: bool,
    pending: VecDeque<PendingDelivery>,
    #[serde(skip)]
    pending_bytes: usize,
    #[serde(skip)]
    pending_deadlines: BTreeMap<Duration, usize>,
    username_verified: bool,
}

impl Session {
    fn persistent(&self) -> bool {
        self.v5
            .as_ref()
            .map_or(self.inbox.is_some(), |v5| v5.session_expiry != 0)
    }

    fn delivery_online(&self) -> bool {
        self.owner.is_some()
            && self
                .internal_bridge
                .as_ref()
                .is_none_or(|bridge| bridge.online)
    }

    fn can_batch_outbound(&self) -> bool {
        // The legacy socket can combine these writes without v5 packet size,
        // topic alias or send-credit decisions in the replicated inbox.
        !self.bridge
            && self.internal_bridge.is_none()
            && self.v5.is_none()
            && self.persistent()
            && self.owner.is_some_and(|owner| owner != Owner::LOCAL)
    }

    fn next_pending_expiry(&self) -> Option<Duration> {
        self.pending_deadlines.first_key_value().map(|(&at, _)| at)
    }

    fn pop_pending(&mut self) -> PendingDelivery {
        let pending = self.pending.pop_front().unwrap();
        let message = &pending.packet.message;
        let bytes = message.payload.len();
        debug_assert!(
            self.pending_bytes >= bytes,
            "queued payload must be accounted for"
        );
        self.pending_bytes = self.pending_bytes.saturating_sub(bytes);
        Self::remove_pending_deadline(&mut self.pending_deadlines, queue_message_expiry(message));
        pending
    }

    fn remove_pending_deadline(deadlines: &mut BTreeMap<Duration, usize>, at: Duration) {
        let Some(count) = deadlines.get_mut(&at) else {
            debug_assert!(false, "queued payload must have a deadline");
            return;
        };
        debug_assert!(*count > 0, "pending deadline must have a live entry");
        *count = count.saturating_sub(1);
        if *count == 0 {
            deadlines.remove(&at);
        }
    }

    fn rebuild_pending_index(&mut self) {
        self.pending_bytes = 0;
        self.pending_deadlines.clear();
        for pending in &self.pending {
            let message = &pending.packet.message;
            self.pending_bytes = self.pending_bytes.saturating_add(message.payload.len());
            let at = queue_message_expiry(message);
            increment_index_count(self.pending_deadlines.entry(at).or_default());
        }
    }
}

// session_expiry.c: session_expiry__add applies the nonzero server cap;
// session_expiry__check expires at the first second strictly past it.
fn session_expiry_deadline(
    now: Duration,
    expiry_interval: Option<u32>,
    cap: Option<Duration>,
) -> Option<Duration> {
    let cap = cap
        .filter(|ttl| !ttl.is_zero())
        .map(|ttl| ttl.min(Duration::from_secs(u64::from(u32::MAX))));
    let requested = expiry_interval
        .filter(|&ttl| ttl != u32::MAX)
        .map(|ttl| Duration::from_secs(u64::from(ttl)));
    let ttl = [requested, cap].into_iter().flatten().min()?;
    Some(if expiry_interval.is_some() {
        Duration::from_secs(now.as_secs())
            .saturating_add(ttl)
            .saturating_add(Duration::from_secs(1))
    } else {
        now.saturating_add(ttl)
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BridgeState {
    pub(crate) name: Arc<str>,
    pub(crate) remote_clientid: Arc<str>,
    pub(crate) reuse_remote_clientid: bool,
    pub(crate) reuse_local_clientid: bool,
    pub(crate) local_clean: bool,
    pub(crate) lazy: bool,
    pub(crate) online: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Subscription {
    qos: QoS,
    bridge: bool,
    no_local: bool,
    retain_as_published: bool,
    identifier: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct SharedKey {
    name: Arc<str>,
    filter: Arc<str>,
}

// Hash client IDs for membership, but keep routing and snapshot order deterministic.
type SharedMembers = LinkedHashMap<Arc<str>, IndexedSubscription, RandomState>;

#[derive(Debug, Serialize, Deserialize)]
struct SharedGroup {
    // All members use the group's stable order as their SQL sub_order.
    // Each member's own order is its current position in the rotation.
    order: u64,
    filter: Arc<str>,
    #[serde(with = "persistence::shared_members")]
    members: SharedMembers,
}

fn join_shared(
    index: &mut SubscriptionIndex<Arc<str>, SharedKey>,
    groups: &mut BTreeMap<SharedKey, SharedGroup>,
    sequence: &mut u64,
    key: SharedKey,
    filter: &str,
    id: &Arc<str>,
    subscription: Subscription,
) -> (u64, u64, Arc<str>) {
    let group = groups.entry(key.clone()).or_insert_with(|| {
        index
            .insert(&key.filter, key.name.clone(), key.clone())
            .unwrap();
        *sequence += 1;
        SharedGroup {
            order: *sequence,
            filter: filter.into(),
            members: SharedMembers::default(),
        }
    });
    let rotation = if let Some(member) = group.members.get_mut(id) {
        // Replacing options must never move this subscriber to the back.
        member.subscription = subscription;
        member.order
    } else {
        *sequence += 1;
        group.members.replace(
            id.clone(),
            IndexedSubscription {
                order: *sequence,
                subscription,
            },
        );
        *sequence
    };
    (group.order, rotation, group.filter.clone())
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct IndexedSubscription {
    order: u64,
    subscription: Subscription,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct NodeIdentity {
    incarnation: Option<[u8; 16]>,
    down: bool,
}

// Mosquitto src/subs.c: sub__tree_print walks the normal and shared trees
// separately. Shared branches omit their group members.
struct DiagnosticBranch<'a> {
    order: u64,
    children: BTreeMap<&'a str, Self>,
    subscribers: Vec<(u64, &'a str, QoS)>,
}

impl<'a> DiagnosticBranch<'a> {
    fn new(order: u64) -> Self {
        Self {
            order,
            children: BTreeMap::new(),
            subscribers: Vec::new(),
        }
    }

    fn branch(&mut self, name: &'a str, order: u64) -> &mut Self {
        let branch = self
            .children
            .entry(name)
            .or_insert_with(|| Self::new(order));
        branch.order = branch.order.min(order);
        branch
    }

    fn path(&mut self, filter: &'a str, order: u64) -> &mut Self {
        filter
            .split('/')
            .fold(self, |branch, level| branch.branch(level, order))
    }

    fn write(&mut self, indent: usize, output: &mut String) {
        use std::fmt::Write as _;

        let mut children: Vec<_> = self.children.iter_mut().collect();
        children.sort_unstable_by_key(|(name, branch)| (branch.order, **name));
        for (name, branch) in children {
            let _ = write!(output, "{:indent$}{name}", "");
            branch
                .subscribers
                .sort_unstable_by_key(|&(order, _, _)| order);
            for &(_, client, qos) in &branch.subscribers {
                let _ = write!(output, " ({client}, {})", qos as u8);
            }
            output.push('\n');
            branch.write(indent + 2, output);
        }
    }
}

impl State {
    pub(crate) fn new(config: Arc<BrokerConfig>) -> Self {
        Self {
            startup_config: config.clone(),
            config,
            ..Self::default()
        }
    }

    pub(crate) fn remove_unconfigured_bridges(&mut self, names: &BTreeSet<&str>) {
        let removed: Vec<_> = self
            .bridges
            .iter()
            .filter(|(name, _)| !names.contains(name.as_ref()))
            .map(|(_, id)| id.clone())
            .collect();
        for id in removed {
            self.remove_session(&id);
            self.persistence_changes += 1;
        }
    }

    pub(crate) fn config(&self) -> &Arc<BrokerConfig> {
        &self.config
    }

    fn set_storage_pressure(&mut self, node: u64, active: bool) {
        if active {
            let was_empty = self.storage_pressure.is_empty();
            self.storage_pressure.insert(node);
            if was_empty {
                tracing::warn!(nodes = ?self.storage_pressure, "Cluster storage pressure is active");
            }
        } else if self.storage_pressure.remove(&node) && self.storage_pressure.is_empty() {
            tracing::warn!(nodes = ?[node], "Cluster storage pressure has cleared");
        }
    }

    pub(crate) fn remove_retired_storage_pressure(&mut self, retired: &BTreeSet<u64>) -> bool {
        let previous = self.storage_pressure.len();
        let nodes = self.nodes.len();
        self.nodes.retain(|id, _| !retired.contains(id));
        let samples_changed = self.sys.retire_nodes(retired);
        let changed = self.nodes.len() != nodes || samples_changed;
        if previous == 0 {
            return changed;
        }
        if self
            .storage_pressure
            .iter()
            .all(|node| retired.contains(node))
        {
            tracing::warn!(nodes = ?self.storage_pressure, "Cluster storage pressure has cleared");
            self.storage_pressure.clear();
        } else {
            self.storage_pressure.retain(|node| !retired.contains(node));
        }
        changed || self.storage_pressure.len() != previous
    }

    fn set_limits(&mut self, limits: ReloadableLimits) {
        self.config = Arc::new(self.startup_config.with_reloadable_limits(&limits));
        self.limits = Some(limits);
    }

    pub(crate) fn subscription_tree(&self) -> String {
        let mut normal = DiagnosticBranch::new(0);
        normal.branch("", 0);
        normal.branch("$SYS", 1);
        // src/topic_tok.c: sub__topic_tokenise duplicates a leading dollar
        // component as a root and child; ordinary and shared roots are empty.
        for (client, session) in self.sessions.iter() {
            for (filter, entry) in &session.filters {
                if let Some((None, path)) = split_filter(filter) {
                    let root = if path.starts_with('$') {
                        dollar_root(path)
                    } else {
                        ""
                    };
                    normal
                        .branch(root, entry.order + 2)
                        .path(path, entry.order)
                        .subscribers
                        .push((entry.order, client, entry.subscription.qos));
                }
            }
        }
        let mut shared = DiagnosticBranch::new(0);
        let root = shared.branch("", 0);
        for (key, group) in &self.groups {
            root.path(&key.filter, group.order);
        }
        let mut output = String::new();
        normal.write(4, &mut output);
        shared.write(4, &mut output);
        output
    }

    pub(crate) fn next_expiry(&self) -> Option<Duration> {
        [
            self.next_session_expiry(),
            self.wills.first_key_value().map(|(&(time, _), _)| time),
            self.retain_sweep,
            self.queue_expiry.at,
            self.pending_wills.next_expiry(),
            self.verdicts.next_expiry(),
            self.pending_import.as_ref().map(PendingImport::deadline),
            self.iot_connections
                .as_ref()
                .and_then(|history| history.next_expiry()),
            self.iot_authorizers
                .as_deref()
                .and_then(iot_authorizer::Grants::next_expiry),
            self.iot
                .as_ref()
                .and_then(|store| store.fleet_next_expiry())
                .map(Duration::from_secs),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(crate) fn expiry_due(&self, now: Duration) -> bool {
        self.next_expiry().is_some_and(|at| at <= now)
            || self.retain_sweep_stalled(now)
            || self.pending_import.as_ref().is_some_and(|p| p.expired(now))
    }

    pub(crate) fn next_session_expiry(&self) -> Option<Duration> {
        self.expirations
            .first_key_value()
            .map(|(&(time, _), _)| time)
    }

    pub(crate) fn has_capacity_for(&self, id: &str) -> bool {
        self.config.global_max_clients == 0
            || self.sessions.len() < self.config.global_max_clients
            || self.sessions.contains_key(id)
    }

    pub(crate) fn acl_text(&self, id: u64) -> Option<&Option<Bytes>> {
        self.acl_text.get(&id)
    }

    pub(crate) fn incarnation(&self, node: u64) -> Option<[u8; 16]> {
        self.nodes.get(&node).and_then(|node| node.incarnation)
    }

    pub(crate) fn install_local_acl(&mut self, id: u64, acl: Option<Arc<AclFile>>) {
        if let Some(acl) = acl {
            self.acls.insert(id, acl);
        } else {
            self.acls.remove(&id);
        }
    }

    pub(crate) fn owns(&self, owner: Owner, lease: &Lease) -> bool {
        self.sessions
            .get(&lease.id)
            .is_some_and(|session| session.owner == Some(owner) && session.epoch == lease.epoch)
    }

    pub(crate) fn bridge_claimed(&self, id: &str, name: &str) -> bool {
        self.sessions
            .get(id)
            .is_some_and(|session| session.owner.is_some() && session.internal_bridge.is_some())
            || self
                .bridge_by_name(name)
                .is_some_and(|session| session.owner.is_some())
    }

    fn bridge_by_name(&self, name: &str) -> Option<&Session> {
        self.bridges.get(name).and_then(|id| self.sessions.get(id))
    }

    pub(crate) fn bridge_remote_id(&self, lease: &Lease) -> Option<Arc<str>> {
        self.sessions
            .get(&lease.id)
            .filter(|session| session.epoch == lease.epoch)
            .and_then(|session| session.internal_bridge.as_ref())
            .map(|bridge| bridge.remote_clientid.clone())
    }

    pub(crate) fn rebuild_bridge_index(&mut self) {
        self.bridges = self
            .sessions
            .iter()
            .filter_map(|(id, session)| {
                session
                    .internal_bridge
                    .as_ref()
                    .map(|bridge| (bridge.name.clone(), id.clone()))
            })
            .collect();
    }

    pub(crate) fn publisher_only(&self, lease: &Lease) -> bool {
        self.sessions.get(&lease.id).is_some_and(|session| {
            session.epoch == lease.epoch
                && session.filters.is_empty()
                && session
                    .inbox
                    .as_ref()
                    .is_none_or(|inbox| !inbox.has_outbound(&self.config))
        })
    }

    pub(crate) fn has_outbound(&self, lease: &Lease) -> bool {
        self.claimed_session(lease)
            .and_then(|s| s.inbox.as_ref())
            .is_some_and(|inbox| inbox.has_outbound(&self.config))
    }

    pub(crate) fn emitted_ack_prefix(
        &self,
        lease: &Lease,
        ids: &[PacketId],
        pending_writes: usize,
        mount_len: usize,
    ) -> usize {
        self.claimed_session(lease)
            .and_then(|session| session.inbox.as_ref())
            .map_or(0, |inbox| {
                inbox.emitted_ack_prefix(ids, pending_writes, mount_len)
            })
    }

    pub(crate) fn outbound_reservation(
        &self,
        lease: &Lease,
        batch: bool,
        clock: impl FnOnce() -> Duration,
    ) -> Option<Operation> {
        let session = self.claimed_session(lease)?;
        let inbox = session.inbox.as_ref()?;
        if !inbox.has_outbound(&self.config) {
            return None;
        }
        let now = clock();
        if batch
            && session.can_batch_outbound()
            && let Some(prefix) = inbox.outbound_prefix(now)
        {
            return Some(Operation::ReserveOutboundPrefix(prefix));
        }
        Some(Operation::ReserveOutbound(now))
    }

    fn claimed_session(&self, lease: &Lease) -> Option<&Session> {
        self.sessions
            .get(&lease.id)
            .filter(|s| s.owner.is_some() && s.epoch == lease.epoch)
    }

    pub(crate) fn owned_leases(&self, owner: Owner) -> impl Iterator<Item = (&Arc<str>, Epoch)> {
        self.active_nodes
            .get(&owner.node)
            .into_iter()
            .flatten()
            .filter_map(move |id| {
                let session = self.sessions.get(id);
                debug_assert!(
                    session.is_some_and(|session| session
                        .owner
                        .is_some_and(|active| active.node == owner.node)),
                    "owner index must contain live sessions on the indexed node"
                );
                let session = session?;
                (session.owner == Some(owner)).then_some((id, session.epoch))
            })
    }

    fn index_owner(
        nodes: &mut BTreeMap<u64, BTreeSet<Arc<str>>>,
        users: &mut BTreeMap<Arc<str>, BTreeSet<Arc<str>>>,
        owner: Owner,
        session: &Session,
    ) {
        let id = &session.publisher.id;
        nodes.entry(owner.node).or_default().insert(id.clone());
        if session.internal_bridge.is_none() {
            let username = &session.publisher.username;
            if let Some(ids) = users.get_mut(username.as_deref().unwrap_or("")) {
                ids.insert(id.clone());
            } else {
                users.insert(
                    username.clone().unwrap_or_default(),
                    BTreeSet::from([id.clone()]),
                );
            }
        }
    }

    fn unindex_user(users: &mut BTreeMap<Arc<str>, BTreeSet<Arc<str>>>, session: &Session) {
        if session.internal_bridge.is_none() {
            let username = session.publisher.username.as_deref().unwrap_or("");
            let Some(ids) = users.get_mut(username) else {
                debug_assert!(false, "active session must have a username bucket");
                return;
            };
            let removed = ids.remove(&session.publisher.id);
            debug_assert!(removed, "username bucket must contain the active session");
            if ids.is_empty() {
                users.remove(username);
            }
        }
    }

    fn unindex_owner(
        nodes: &mut BTreeMap<u64, BTreeSet<Arc<str>>>,
        users: &mut BTreeMap<Arc<str>, BTreeSet<Arc<str>>>,
        owner: Owner,
        session: &Session,
    ) {
        if let Some(ids) = nodes.get_mut(&owner.node) {
            let removed = ids.remove(&session.publisher.id);
            debug_assert!(removed, "node bucket must contain the active session");
            if ids.is_empty() {
                nodes.remove(&owner.node);
            }
        } else {
            debug_assert!(false, "active session must have a node bucket");
        }
        Self::unindex_user(users, session);
    }

    pub(crate) fn offline_lazy_pending(&self, lease: &Lease) -> Option<usize> {
        self.sessions
            .get(&lease.id)
            .filter(|s| s.epoch == lease.epoch)
            .filter(|s| {
                s.internal_bridge
                    .as_ref()
                    .is_some_and(|bridge| bridge.lazy && !bridge.online)
            })
            .and_then(|s| s.inbox.as_ref())
            .map(Inbox::outgoing_count)
    }

    pub(crate) fn has_reserved_outbound(&self, lease: &Lease) -> bool {
        self.sessions
            .get(&lease.id)
            .filter(|s| s.epoch == lease.epoch)
            .and_then(|s| s.inbox.as_ref())
            .is_some_and(Inbox::has_reserved)
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> Vec<u8> {
        crate::snapshot::encode(self)
    }

    #[cfg(test)]
    pub(crate) fn restore(&mut self, bytes: &[u8]) -> Result<Self, crate::ClusterError> {
        self.install(crate::snapshot::decode(bytes)?)
    }

    pub(crate) fn install(&mut self, mut restored: Self) -> Result<Self, crate::ClusterError> {
        fn invalid(error: impl std::fmt::Display) -> crate::ClusterError {
            crate::ClusterError::Restore(error.to_string())
        }
        if !aws::compatible_namespace(restored.iot.as_deref(), self.startup_config.iot.as_ref()) {
            return Err(invalid("AWS IoT data belongs to another region or account"));
        }
        if restored.clock < self.clock {
            return Err(invalid("broker data rewinds the cluster clock"));
        }
        restored.startup_config = self.startup_config.clone();
        restored.external_plugins = self.external_plugins.clone();
        restored.verdicts.rebuild_deadlines();
        let saved_tick = restored.queue_expiry.at;
        restored.queue_expiry = QueueExpiry::with_wills(&restored.pending_wills);
        for (id, session) in restored.sessions.iter_mut() {
            restored.queue_expiry.restore(session);
            if let Some(bridge) = &session.internal_bridge {
                restored.bridges.insert(bridge.name.clone(), id.clone());
            }
            if let Some(owner) = session.owner {
                Self::index_owner(
                    &mut restored.active_nodes,
                    &mut restored.active_users,
                    owner,
                    session,
                );
            }
            if let Some(inbox) = &mut session.inbox {
                inbox.restore_mids();
            }
            if !session.pending.is_empty() {
                restored.pending_sessions.invalidate(id);
            }
        }
        // Preserve even a tick pointing at a delivery drained after scheduling it.
        restored.queue_expiry.at = saved_tick;
        if let Some(limits) = &restored.limits {
            restored.config = Arc::new(restored.startup_config.with_reloadable_limits(limits));
        } else {
            restored.config = restored.startup_config.clone();
        }
        for (&id, text) in restored.acl_text.iter() {
            if let Some(text) = text {
                restored
                    .acls
                    .insert(id, Arc::new(AclFile::parse(text).map_err(invalid)?));
            }
        }
        // Sort by original insertion order, not by the current owner or
        // shared rotation. Replacements must not reorder matching leaves.
        let mut normal = Vec::new();
        for (id, session) in restored.sessions.iter() {
            for (filter, entry) in &session.filters {
                let (group, path) =
                    split_filter(filter).ok_or_else(|| invalid("invalid stored subscription"))?;
                if group.is_none() {
                    normal.push((entry.order, path, id, entry.subscription));
                }
            }
        }
        restored.subscriptions[0] = normal.len();
        normal.sort_unstable_by_key(|entry| entry.0);
        for (_, path, id, sub) in normal {
            restored
                .normal
                .insert(path, id.clone(), sub)
                .map_err(invalid)?;
            track_dollar_root(&mut restored.dollar_roots, path);
        }
        let mut groups: Vec<_> = restored.groups.iter().collect();
        restored.subscriptions[1] = groups.iter().map(|(_, group)| group.members.len()).sum();
        groups.sort_unstable_by_key(|(_, group)| group.order);
        for (key, _) in groups {
            restored
                .shared
                .insert(&key.filter, key.name.clone(), key.clone())
                .map_err(invalid)?;
        }
        Ok(std::mem::replace(self, restored))
    }

    pub(crate) fn apply(&mut self, command: Command) -> Outcome {
        let mut effects = Vec::new();
        let reply = self.apply_into(command, &mut effects);
        Outcome { reply, effects }
    }

    pub(super) fn apply_into(&mut self, command: Command, effects: &mut Vec<Effect>) -> Reply {
        let eager = matches!(&command, Command::EagerBatch(_));
        match command {
            Command::ReloadLimits(limits) => {
                self.set_limits(limits);
                Reply::NoChange
            }
            Command::StoragePressure { node, active } => {
                self.set_storage_pressure(node, active);
                Reply::NoChange
            }
            Command::SetAcl {
                security,
                text,
                initial,
            } => {
                if !initial || !self.acl_text.contains_key(&security) {
                    let parsed = match text.as_ref().map(|text| AclFile::parse(text)).transpose() {
                        Ok(acl) => acl.map(Arc::new),
                        Err(_) => {
                            return Reply::InvalidAcl;
                        }
                    };
                    self.install_local_acl(security, parsed);
                    self.acl_text.insert(security, text);
                }
                Reply::NoChange
            }
            Command::InitDynamicSecurity(data) => {
                if self.dynamic_security.is_none() {
                    *self.dynamic_security = Some(DynamicPolicy { revision: 1, data });
                    Reply::DynamicSecurityInitialized
                } else {
                    Reply::NoChange
                }
            }
            Command::DynamicSecurityControl(control) => self.dynamic_control(control, effects),
            Command::BrokerControl(control) => self.broker_control(control, effects),
            Command::Iot(request, policy_target) => {
                if mqx_iot::provisioning::handles(&request) {
                    return self.reject_reserved_fleet();
                }
                Reply::Iot(Box::new(self.apply_iot(
                    *request,
                    policy_target.as_deref(),
                    effects,
                )))
            }
            Command::IotProvisionAdmin(request, policy_target) => {
                self.apply_fleet_admin(*request, policy_target.as_deref(), effects)
            }
            Command::IotLogging(control, sink, policy_target) => Reply::Iot(Box::new(
                self.apply_iot_logging(*control, sink.as_deref(), policy_target.as_deref()),
            )),
            Command::IotProvisionDevice(lease, connection, command, now) => {
                self.apply_fleet_device(&lease, connection, *command, now, effects)
            }
            Command::IotAuthorizerPublish(request, authorization) => Reply::Iot(Box::new(
                self.apply_authorizer_publish(*request, *authorization, effects),
            )),
            Command::IotJitr(attempt, domain, now) => {
                self.apply_iot_jitr(*attempt, domain.as_deref(), now, effects);
                Reply::NoChange
            }
            Command::IotComplete {
                id,
                region,
                account,
            } => {
                if self.iot.as_mut().is_some_and(|store| {
                    store.accepts_namespace(&region, &account) && store.complete(id)
                }) {
                    self.persistence_changes += 1;
                }
                Reply::NoChange
            }
            Command::IotTransientAck(lease, nonce) => {
                if self.claimed_session(&lease).is_some_and(|session| {
                    session.inbox.is_none() && session.publisher.device_target.is_some()
                }) {
                    effects.push(Effect::IotDirectAck(nonce));
                }
                Reply::NoChange
            }
            Command::IotConnectFailed {
                id,
                target,
                event,
                now,
            } => {
                self.lifecycle_failed(&id, &target, *event, now, effects);
                Reply::NoChange
            }
            Command::Boot {
                owner,
                previous,
                now,
            } => {
                let node = self.nodes.entry(owner.node).or_default();
                if node.incarnation != Some(owner.incarnation) {
                    if node.incarnation != previous {
                        // A forwarded boot from the previous process may
                        // arrive after its successor has installed a fence.
                        return Reply::Stale;
                    }
                    node.incarnation = Some(owner.incarnation);
                    node.down = false;
                    self.lose_node(owner.node, now, effects);
                }
                Reply::NoChange
            }
            Command::Claim {
                owner,
                token,
                request,
            } => self.claim(owner, token, request, effects),
            Command::ImportPersistence {
                offset,
                bytes,
                finish,
                now,
            } => self.apply_import_part(offset, bytes, finish, now),
            Command::Sys(tick) => {
                self.sample_sys(tick, effects, |_| {});
                Reply::NoChange
            }
            Command::SysLog {
                topic,
                payload,
                now,
            } => {
                self.publish_system(
                    &topic,
                    payload,
                    now,
                    Some(now.saturating_add(Duration::from_secs(20))),
                    effects,
                );
                Reply::NoChange
            }
            Command::Expire(now) => {
                self.expire(now, effects);
                Reply::NoChange
            }
            Command::AdvanceClock { previous, now } => {
                if self.clock == previous && previous.is_none_or(|clock| now > clock) {
                    self.clock = Some(now);
                    for node in std::mem::take(&mut self.clock_pending_losses) {
                        self.lose_node(node, now, effects);
                    }
                    self.expire(now, effects);
                }
                Reply::NoChange
            }
            Command::ResolveVerdicts {
                now,
                target,
                mut verdicts,
            } => {
                ResolvedVerdict::sort(&mut verdicts);
                self.resolve_verdicts(now, target, &verdicts, effects);
                Reply::NoChange
            }
            Command::Act(lease, action) => self.act(&lease, action, None, effects),
            Command::Batch(batch) | Command::EagerBatch(batch) => Reply::Batched(
                batch
                    .into_iter()
                    .map(|entry| match entry {
                        BatchEntry::Claim {
                            owner,
                            token,
                            request,
                        } => vec![self.claim(owner, token, *request, effects)],
                        BatchEntry::Act(entry) => {
                            let mut operations = entry.operations.into_iter().peekable();
                            let mut pinned = Vec::new();
                            while let Some(Operation::Authorize(_)) = operations.peek() {
                                let Some(Operation::Authorize(mut verdicts)) = operations.next()
                                else {
                                    unreachable!();
                                };
                                if pinned.is_empty() {
                                    pinned = verdicts;
                                } else {
                                    pinned.append(&mut verdicts);
                                }
                            }
                            if !pinned.is_empty() && self.claimed_session(&entry.lease).is_some() {
                                ResolvedVerdict::sort(&mut pinned);
                                let now = operations
                                    .peek()
                                    .and_then(Operation::verdict_time)
                                    .unwrap_or_default();
                                self.cache_verdicts(&pinned, now);
                            }
                            let pins = (!pinned.is_empty()).then(|| PinnedVerdicts::new(&pinned));
                            let mut replies = Vec::with_capacity(operations.len());
                            for operation in operations {
                                let first_effect = effects.len();
                                let now = operation.verdict_time().unwrap_or_default();
                                let reply =
                                    self.act(&entry.lease, operation, pins.as_ref(), effects);
                                if eager {
                                    self.reserve_ready(now, &mut effects[first_effect..]);
                                }
                                let stop = matches!(
                                    reply,
                                    Reply::Stale | Reply::ProtocolError | Reply::ExternalAclError
                                );
                                replies.push(reply);
                                if stop {
                                    break;
                                }
                            }
                            replies
                        }
                    })
                    .collect(),
            ),
        }
    }

    // database.c: db__message_insert_outgoing calls
    // db__message_write_inflight_out_latest for newly admitted online messages.
    // Queue the transport's send and persist its DUP transition in the same
    // entry; messages outside the in-flight window are still unattempted.
    // ACKs have no command time; the transport still checks the current
    // deadline even when an eager reservation was made without a clock.
    fn reserve_ready(&mut self, now: Duration, effects: &mut [Effect]) {
        for effect in effects {
            let Effect::Ready(lease) = effect else {
                continue;
            };
            let session = self.sessions.get_mut(&lease.id).unwrap();
            if session.owner.is_some_and(|owner| owner != Owner::LOCAL)
                && let Some(packet) = session
                    .inbox
                    .as_mut()
                    .unwrap()
                    .reserve_ready_qos1(now, |_| true)
            {
                *effect = Effect::ReservedOutbound {
                    owner: lease.epoch,
                    packet,
                };
            }
        }
    }

    pub(crate) fn node_event(
        &mut self,
        index: u64,
        node_id: u64,
        down: bool,
        app_time: Option<Duration>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        self.applied = index;
        if let Some(node) = self.nodes.get_mut(&node_id) {
            node.down = down;
        }
        if down {
            if let Some(now) = app_time.max(self.clock) {
                self.lose_node(node_id, now, &mut effects);
            } else {
                // The database fenced the node; defer the MQTT deadlines and wills
                // to the first committed clock. Keep this loss even if the
                // node renews its lease or is removed before activation.
                self.clock_pending_losses.insert(node_id);
            }
        }
        effects
    }

    fn lose_node(&mut self, node: u64, now: Duration, effects: &mut Vec<Effect>) {
        // The failed node's sockets are all gone before any will is routed.
        // Persistent subscribers on it get offline queue limits, not an
        // in-flight allowance merely because their disconnect sorts later.
        let Some(mut lost) = self.active_nodes.remove(&node) else {
            return;
        };
        lost.retain(|id| {
            let Some(session) = self.sessions.get_mut(id) else {
                debug_assert!(false, "node bucket must contain an existing session");
                return false;
            };
            if session.owner.is_none_or(|owner| owner.node != node) {
                debug_assert!(false, "indexed session must be active on the lost node");
                return false;
            }
            Self::unindex_user(&mut self.active_users, session);
            session.owner = None;
            effects.push(Effect::Takeover(session.epoch));
            true
        });
        for id in lost {
            self.lifecycle_disconnect(&id, now, LifecycleEnd::Lost, effects);
            self.offline(id, now, false, effects);
        }
    }

    fn expire(&mut self, now: Duration, effects: &mut Vec<Effect>) {
        self.expire_import(now);
        if self.verdicts.next_expiry().is_some_and(|at| at <= now) {
            self.verdicts.expire(now);
        }
        if self
            .iot
            .active_mut(|s| s.fleet_next_expiry().is_some_and(|at| at <= now.as_secs()))
            .is_some_and(|s| s.fleet_expire(now.as_secs()))
        {
            self.persistence_changes += 1;
        }
        if let Some(history) = self
            .iot_connections
            .active_mut(|h| h.next_expiry().is_some_and(|at| at <= now))
        {
            history.expire(now);
        }
        if let Some(grants) = self
            .iot_authorizers
            .active_mut(|g| g.next_expiry().is_some_and(|at| at <= now))
        {
            grants.expire(now);
        }
        if self.queue_expiry.at.is_some_and(|at| at <= now) {
            self.expire_queues(now, effects);
        }
        if self.pending_wills.next_expiry().is_some_and(|at| at <= now) {
            self.expire_parked_wills(now, effects);
        }
        // will_delay.c: will_delay__check publishes even when the session
        // itself does not expire. Session expiry cancels a later Will timer.
        while let Some((&(at, _), id)) = self.expirations.first_key_value() {
            if at > now {
                break;
            }
            let id = id.clone();
            let will = self.take_will(&id, now);
            self.remove_session(&id);
            if let Some(will) = will {
                self.publish_will(will, now, effects);
            }
            self.sys_counters.add(Metric::Expired, 1);
            self.session_expirations += 1;
            effects.push(Effect::Expired(id));
        }
        while let Some((&(at, _), id)) = self.wills.first_key_value() {
            if at > now {
                break;
            }
            let id = id.clone();
            if let Some(will) = self.take_will(&id, now) {
                self.publish_will(will, now, effects);
            }
        }
        if self.retain_sweep.is_some_and(|at| at <= now) {
            let before = self.retained.count();
            let pending = self.retained.expire(
                now,
                self.config.retain_max_age,
                &mut self.persistence_changes,
                |source| self.sessions.contains_key(source),
            );
            self.retained_expirations += (before - self.retained.count()) as u64;
            self.retain_sweep = pending.then(|| now.saturating_add(self.retained_sweep_interval()));
        } else if self.retain_sweep_stalled(now) {
            // Rebase only the periodic sweep, not the absolute message deadlines.
            self.retain_sweep = Some(now.saturating_add(self.retained_sweep_interval()));
        }
    }

    fn rebuild_queue_expiry(&mut self) {
        let mut expiry = QueueExpiry::with_wills(&self.pending_wills);
        for session in self.sessions.values_mut() {
            expiry.restore(session);
        }
        self.queue_expiry = expiry;
    }

    fn expire_queues(&mut self, now: Duration, effects: &mut Vec<Effect>) {
        for id in self.queue_expiry.take_due(now) {
            let Some(session) = self.sessions.get_mut(&id) else {
                debug_assert!(false, "due queue must belong to an existing session");
                continue;
            };
            if let Some(inbox) = &mut session.inbox
                && inbox.next_expiry().is_some_and(|at| at <= now)
            {
                let expired = inbox.expire(now);
                self.persistence_changes += expired;
                if expired != 0
                    && session.owner.is_some()
                    && session
                        .internal_bridge
                        .as_ref()
                        .is_none_or(|bridge| bridge.online)
                    && inbox.has_outbound(&self.config)
                {
                    effects.push(Effect::Ready(Lease {
                        id: id.clone(),
                        epoch: session.epoch,
                    }));
                }
            }
            // Pending ACL deliveries were checked at the exact deadline
            // whenever any queue tick fired, even before their own rounded tick.
            if session.next_pending_expiry().is_none_or(|at| at > now) {
                self.queue_expiry.update(session);
                continue;
            }
            let mut first = true;
            let mut first_expired = false;
            session.pending.retain(|pending| {
                let message = &pending.packet.message;
                let expired = message.expired(now);
                if std::mem::take(&mut first) {
                    first_expired = expired;
                }
                if expired {
                    Session::remove_pending_deadline(
                        &mut session.pending_deadlines,
                        queue_message_expiry(message),
                    );
                    let bytes = message.payload.len();
                    debug_assert!(
                        session.pending_bytes >= bytes,
                        "queued payload must be accounted for"
                    );
                    session.pending_bytes -= bytes;
                }
                !expired
            });
            trim_queue(&mut session.pending);
            // A newly exposed front may already be allowed or need another
            // verdict. The resolver advances the queue even with no keys.
            if first_expired && let Some(pending) = session.pending.front() {
                let acl = Acls::new(
                    &self.acls,
                    self.dynamic_security.as_ref(),
                    &self.external_plugins,
                    &self.verdicts,
                    self.iot.as_deref().zip(self.config.iot.as_ref()),
                    self.iot_authorizers.as_deref(),
                    VerdictContext::new(now),
                );
                effects.push(Effect::NeedVerdicts {
                    target: VerdictTarget::Session(session.owner),
                    keys: pending.needed(acl, session, &self.config),
                });
            }
            if session.pending.is_empty() {
                self.pending_sessions.remove(&id);
            } else if first_expired {
                self.pending_sessions.invalidate(&id);
            }
            self.queue_expiry.update(session);
        }
    }

    fn retained_sweep_interval(&self) -> Duration {
        self.config
            .retain_expiry_interval
            .unwrap_or(Duration::from_secs(3600))
    }

    fn retain_sweep_stalled(&self, now: Duration) -> bool {
        self.retain_sweep
            .is_some_and(|at| at > now.saturating_add(self.retained_sweep_interval()))
    }

    fn expire_import(&mut self, now: Duration) {
        if self.pending_import.as_ref().is_some_and(|p| p.expired(now)) {
            self.pending_import = None;
        }
    }

    fn retained_fits(&self, topic: &str, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let limits = self.config.storage;
        let old = self.retained.get(topic);
        let previous = old.map_or(0, |m| m.payload_len());
        (old.is_some()
            || limits.global_max_retained_messages == 0
            || (self.retained.count() as usize) < limits.global_max_retained_messages)
            && (bytes <= previous
                || limits.global_max_retained_bytes == 0
                || (self.retained.bytes() as u64).saturating_add((bytes - previous) as u64)
                    <= limits.global_max_retained_bytes)
    }

    fn store_retained(&mut self, message: &Arc<Message>, now: Duration) {
        if self.retained.changed.position != 0 {
            message.identify(&mut self.last_publication);
        }
        self.retained.store(message);
        if self.retained.has_messages() {
            if self.retain_sweep.is_none() {
                self.retain_sweep = Some(now.saturating_add(self.retained_sweep_interval()));
            }
        } else {
            self.retain_sweep = None;
        }
    }

    fn take_will(&mut self, id: &Arc<str>, now: Duration) -> Option<PendingWill> {
        let session = self.sessions.get_mut(id).unwrap();
        if let Some(at) = session.will_at.take() {
            self.wills.remove(&(at, session.epoch));
        }
        session.will.take().map(|packet| {
            let (properties, expiry) = session.v5.as_mut().map_or((Vec::new(), 0), |v5| {
                (std::mem::take(&mut v5.will_properties), v5.will_expiry)
            });
            PendingWill {
                source: session.publisher.clone(),
                packet: *packet,
                properties,
                expiry,
                internal_bridge: session.internal_bridge.is_some(),
                published_at: now,
            }
        })
    }

    fn offline(&mut self, id: Arc<str>, now: Duration, graceful: bool, effects: &mut Vec<Effect>) {
        self.lifecycle_disconnect(&id, now, LifecycleEnd::Unknown, effects);
        if self.iot_connections.is_some() {
            self.record_iot_disconnect(&id, now, false);
        }
        let session = self.sessions.get_mut(&id).unwrap();
        let expiry = session.v5.as_ref().map(|v5| v5.session_expiry);
        let persistent = expiry.map_or(session.inbox.is_some(), |interval| interval != 0);
        let delay = session.v5.as_ref().map_or(0, |v5| v5.will_delay);
        // context.c: context__send_will delays only if both intervals are nonzero.
        if !graceful && persistent && delay != 0 && session.will.is_some() {
            let at = Duration::from_secs(now.as_secs())
                .saturating_add(Duration::from_secs(u64::from(delay)));
            session.will_at = Some(at);
            self.wills.insert((at, session.epoch), id.clone());
        } else if let Some(will) = self.take_will(&id, now).filter(|_| !graceful) {
            self.publish_will(will, now, effects);
        }
        if !persistent {
            self.remove_session(&id);
            return;
        }
        let session = self.sessions.get_mut(&id).unwrap();
        if let Some(owner) = session.owner.take() {
            Self::unindex_owner(
                &mut self.active_nodes,
                &mut self.active_users,
                owner,
                session,
            );
        }
        if !session.pending.is_empty() {
            self.pending_sessions.invalidate(&id);
        }
        session.inbox.as_mut().unwrap().reset_outbound();
        if let Some(bridge) = &mut session.internal_bridge {
            session.inbox.as_mut().unwrap().reset_bridge_mids();
            bridge.online = false;
            // An unowned bridge can outlive a removed configuration. A real
            // failover reclaims it and cancels this deadline like any session.
            let at = now.saturating_add(Duration::from_secs(30 * 86400));
            session.expires = Some(at);
            self.expirations.insert((at, session.epoch), id);
            return;
        }
        let pending_id = (!session.pending.is_empty()).then(|| id.clone());
        if let Some(at) =
            session_expiry_deadline(now, expiry, self.config.persistent_client_expiration)
        {
            session.expires = Some(at);
            self.expirations.insert((at, session.epoch), id);
        }
        if let Some(id) = pending_id {
            self.request_pending(&id, now, effects);
        }
    }

    // handle_connect.c: connect__on_authorised transfers the old session only
    // on Clean Start=false and when its expiry interval allows persistence.
    fn claim(
        &mut self,
        owner: Owner,
        token: ClaimToken,
        mut claim: Claim,
        effects: &mut Vec<Effect>,
    ) -> Reply {
        let custom = claim
            .publisher
            .device_target
            .as_deref()
            .is_some_and(iot_authorizer::is_marker);
        if custom != claim.iot_authorization.is_some() {
            return Reply::Unauthorized;
        }
        if claim
            .publisher
            .device_target
            .as_deref()
            .and_then(mqx_iot::provisioning::bootstrap_arn)
            .is_some()
            && (!claim.clean_start
                || claim.will.is_some()
                || claim.v5.as_ref().is_some_and(|v5| v5.session_expiry != 0))
        {
            return Reply::Unauthorized;
        }
        if claim.publisher.device_target.is_some() {
            if claim.bridge || claim.internal_bridge.is_some() {
                return Reply::Unauthorized;
            }
            let allowed = if custom {
                self.authorizer_claim_allowed(&claim)
            } else {
                let acl = self.acl_at(VerdictContext::new(claim.now));
                acl.device_allows(
                    &claim.publisher,
                    "iot:Connect",
                    "client",
                    &claim.publisher.id,
                ) && claim.will.as_ref().is_none_or(|will| {
                    acl.device_allows(&claim.publisher, "iot:Publish", "topic", &will.topic)
                })
            };
            if !allowed {
                return Reply::Unauthorized;
            }
        }
        if claim.dynamic_security_revision.is_some_and(|revision| {
            self.dynamic_security
                .as_ref()
                .is_none_or(|policy| policy.revision != revision)
        }) {
            return Reply::DynamicSecurityChanged;
        }
        self.expire_import(claim.now);
        if self.pending_import.is_some() {
            // Do not expose half of a bootstrap import to clients on other peers.
            return Reply::Stale;
        }
        if owner != Owner::LOCAL
            && !self
                .nodes
                .get(&owner.node)
                .is_some_and(|node| !node.down && node.incarnation == Some(owner.incarnation))
        {
            return Reply::Stale;
        }
        if let Some(bridge) = &mut claim.internal_bridge {
            if self.bridge_claimed(&claim.publisher.id, &bridge.name) {
                return Reply::Stale;
            }
            if let Some(previous) = self.bridge_by_name(&bridge.name) {
                // Host-derived IDs must not change when a bridge moves to
                // another node; otherwise the remote and local sessions fork.
                if bridge.reuse_remote_clientid {
                    bridge.remote_clientid = previous
                        .internal_bridge
                        .as_ref()
                        .unwrap()
                        .remote_clientid
                        .clone();
                }
                if bridge.reuse_local_clientid {
                    claim.publisher.id = previous.publisher.id.clone();
                } else if claim.publisher.id != previous.publisher.id {
                    let old = previous.publisher.id.clone();
                    self.remove_session(&old);
                }
            }
        } else if self
            .sessions
            .get(&claim.publisher.id)
            .is_some_and(|session| session.internal_bridge.is_some())
        {
            return Reply::Stale;
        }
        let id = claim.publisher.id.clone();
        // MQExtended refuses new persistent MQTT sessions under storage pressure.
        if !self.storage_pressure.is_empty()
            && claim.internal_bridge.is_none()
            && claim
                .v5
                .as_ref()
                .map_or(!claim.clean_start, |v5| v5.session_expiry != 0)
            && self
                .sessions
                .get(&id)
                .is_none_or(|session| session.expires.is_some_and(|at| at <= claim.now))
        {
            return Reply::StoragePressure;
        }
        if claim.internal_bridge.is_none() && !self.has_capacity_for(&id) {
            return Reply::Full;
        }
        let mut present = false;
        if let Some(previous) = self.sessions.get(&id) {
            let expired = previous.expires.is_some_and(|at| at <= claim.now);
            if !expired
                && !iot_authorizer::same_principal(
                    previous.publisher.device_target.as_deref(),
                    claim.publisher.device_target.as_deref(),
                )
            {
                return Reply::Unauthorized;
            }
            let due_will = previous.will_at.is_some_and(|at| at <= claim.now);
            let persistent = previous.persistent();
            let active = previous.owner.is_some();
            if active {
                effects.push(Effect::Takeover(previous.epoch));
                self.lifecycle_disconnect(&id, claim.now, LifecycleEnd::Duplicate, effects);
            }
            present = !claim.clean_start && persistent && !expired;
            let will = self.take_will(&id, claim.now);
            if !present {
                self.remove_session(&id);
            } else if let Some(previous) = self.sessions.get_mut(&id)
                && let Some(at) = previous.expires.take()
            {
                self.expirations.remove(&(at, previous.epoch));
            }
            if let Some(will) = will.filter(|_| !present || due_will) {
                self.publish_will(will, claim.now, effects);
            }
            if expired {
                self.session_expirations += 1;
                effects.push(Effect::Expired(id.clone()));
            }
        }
        ResolvedVerdict::sort(&mut claim.verdicts);
        self.cache_verdicts(&claim.verdicts, claim.now);
        // handle_connect.c: connect__on_authorised counts non-clean CONNECTs.
        self.persistence_changes += u64::from(!claim.clean_start);
        self.last_epoch += 1;
        let epoch = self.last_epoch;
        self.bind_authorizer(&id, epoch, &mut claim);
        if let Some(previous) = self.sessions.get(&id)
            && let Some(owner) = previous.owner
        {
            Self::unindex_owner(
                &mut self.active_nodes,
                &mut self.active_users,
                owner,
                previous,
            );
        }
        let session = self.sessions.entry(id.clone()).or_insert_with(|| Session {
            publisher: claim.publisher.clone(),
            epoch,
            owner: Some(owner),
            bridge: claim.bridge,
            max_qos: claim.max_qos,
            inbox: (!claim.local_inbox()).then(Inbox::default),
            filters: BTreeMap::new(),
            will: None,
            expires: None,
            v5: None,
            will_at: None,
            internal_bridge: None,
            clean_start: claim.clean_start,
            pending: VecDeque::new(),
            pending_bytes: 0,
            pending_deadlines: BTreeMap::new(),
            username_verified: false,
        });
        session.publisher = claim.publisher;
        session.username_verified = claim.username_verified;
        session.epoch = epoch;
        session.owner = Some(owner);
        session.will = claim.will.map(Box::new);
        session.v5 = claim.v5;
        session.bridge = claim.bridge;
        session.max_qos = claim.max_qos;
        if let Some(bridge) = &claim.internal_bridge {
            if let Some(previous) = &session.internal_bridge
                && previous.name != bridge.name
            {
                self.bridges.remove(&previous.name);
            }
            self.bridges.insert(bridge.name.clone(), id.clone());
        }
        session.internal_bridge = claim.internal_bridge;
        Self::index_owner(
            &mut self.active_nodes,
            &mut self.active_users,
            owner,
            session,
        );
        session.clean_start = claim.clean_start;
        if let Some(inbox) = &mut session.inbox {
            inbox.reset_bridge_mids();
            inbox.receive_maximum = session
                .v5
                .as_ref()
                .map(|v5| v5.outgoing_maximum(&self.config));
        }
        if present {
            let publisher = &session.publisher;
            let internal_bridge = session.internal_bridge.is_some();
            let pinned = PinnedVerdicts::new(&claim.verdicts);
            let acl = Acls::new(
                &self.acls,
                self.dynamic_security.as_ref(),
                &self.external_plugins,
                &self.verdicts,
                self.iot.as_deref().zip(self.config.iot.as_ref()),
                self.iot_authorizers.as_deref(),
                VerdictContext::new(claim.now).with_pins(&pinned, true),
            );
            let iot = self.config.iot.is_some() || self.iot.is_some();
            session.inbox.as_mut().unwrap().resume(
                |message, writing| {
                    let topic = &message.topic;
                    if iot && message.source.id.as_ref() == aws::DIRECT_SOURCE {
                        return false;
                    }
                    if iot && aws::reserved(topic) {
                        return !writing
                            && message.source.id.as_ref() == aws::SERVICE_SOURCE
                            && !internal_bridge
                            && (if aws::event_topic(topic) {
                                publisher.device_target.as_deref().is_some_and(|target| {
                                    aws::certificate_principal(target).is_some()
                                })
                            } else {
                                aws::broadcast_thing(topic).is_some_and(|thing| {
                                    acl.owns_shadow(publisher, claim.username_verified, thing)
                                })
                            })
                            && acl.check(publisher, topic, Access::Read, false, None)
                                == AclDecision::Allow;
                    }
                    // A replica may see a queued publication the claiming node
                    // could not precheck. It already passed ACL when queued.
                    internal_bridge
                        || matches!(
                            acl.check(
                                publisher,
                                topic,
                                external::inbox_access(writing),
                                false,
                                None
                            ),
                            AclDecision::Allow | AclDecision::Missing(_)
                        )
                },
                &self.config,
                claim.now,
            );
            self.queue_expiry.update(session);
        }
        if session.publisher.device_target.is_some() || self.iot_connections.is_some() {
            self.record_iot_claim(&id, claim.now);
        }
        let lease = Lease { id, epoch };
        if owner != Owner::LOCAL {
            effects.push(Effect::Attach {
                owner,
                token,
                lease: lease.clone(),
            });
        }
        if present && (self.config.iot.is_some() || self.iot.is_some()) {
            let session = self.sessions.get_mut(&lease.id).unwrap();
            session
                .pending
                .retain(|entry| !aws::reserved(&entry.packet.message.topic));
            session.rebuild_pending_index();
            self.queue_expiry.update(session);
            if session.pending.is_empty() {
                self.pending_sessions.remove(&lease.id);
            }
        }
        if present && !self.sessions[&lease.id].pending.is_empty() {
            self.pending_sessions.invalidate(&lease.id);
            self.request_pending(&lease.id, claim.now, effects);
        }
        Reply::Claimed { lease, present }
    }

    fn act(
        &mut self,
        lease: &Lease,
        operation: Operation,
        pinned: Option<&PinnedVerdicts<'_>>,
        effects: &mut Vec<Effect>,
    ) -> Reply {
        let inbox_changed = match &operation {
            Operation::Receive(publication)
            | Operation::ReceiveAdmitted(publication)
            | Operation::ReceiveBirth { publication, .. }
            | Operation::IotReceive(publication, ..) => publication.packet.packet_id.is_some(),
            Operation::Ack(..)
            | Operation::Release(..)
            | Operation::NextOutbound(_)
            | Operation::ReserveOutbound(_)
            | Operation::BridgePrepare { .. }
            | Operation::BridgeOnline { .. } => true,
            _ => false,
        };
        let reply = self.act_inner(lease, operation, pinned, effects);
        if inbox_changed
            && !matches!(reply, Reply::Stale)
            && let Some(session) = self.sessions.get(&lease.id)
        {
            self.queue_expiry.update(session);
        }
        reply
    }

    fn act_inner(
        &mut self,
        lease: &Lease,
        operation: Operation,
        pinned: Option<&PinnedVerdicts<'_>>,
        effects: &mut Vec<Effect>,
    ) -> Reply {
        let mut context = VerdictContext::new(operation.verdict_time().unwrap_or_default());
        if let Some(pinned) = pinned {
            context = context.with_pins(pinned, true);
        }
        let acl = Acls::new(
            &self.acls,
            self.dynamic_security.as_ref(),
            &self.external_plugins,
            &self.verdicts,
            self.iot.as_deref().zip(self.config.iot.as_ref()),
            self.iot_authorizers.as_deref(),
            context,
        );
        let Some(session) = self.sessions.for_action(lease, &operation) else {
            return Reply::Stale;
        };
        let admitted_local = matches!(
            &operation,
            Operation::ReceiveAdmitted(_)
                | Operation::IotReceive(_, true, _)
                | Operation::ReceiveBirth {
                    admitted_local: true,
                    ..
                }
        );
        let birth = matches!(&operation, Operation::ReceiveBirth { .. });
        let mut mqtt_scope = None;
        let operation = match operation {
            Operation::IotReceive(publication, _, scope) => {
                mqtt_scope = Some(scope);
                Operation::Receive(publication)
            }
            operation => operation,
        };
        match operation {
            Operation::Disconnect {
                graceful,
                now,
                expiry,
            }
            | Operation::IotLifecycleDisconnect {
                graceful,
                now,
                expiry,
                ..
            } => {
                let reason = match operation {
                    Operation::IotLifecycleDisconnect { reason, .. } => reason,
                    _ => LifecycleEnd::Unknown,
                };
                if let Some((v5, expiry)) = session.v5.as_mut().zip(expiry) {
                    v5.session_expiry = expiry;
                }
                self.lifecycle_disconnect(&lease.id, now, reason, effects);
                self.offline(lease.id.clone(), now, graceful, effects);
                Reply::NoChange
            }
            Operation::IotLifecycleConnected(event, now) => {
                self.lifecycle_connect(lease, *event, now, effects);
                Reply::NoChange
            }
            Operation::BridgePrepare {
                filters,
                will,
                max_qos,
                clean_incoming,
                receive_maximum,
                now: _,
            } => {
                let bridge = session
                    .internal_bridge
                    .as_mut()
                    .expect("internal bridge session");
                bridge.online = false;
                session.max_qos = max_qos;
                session.will = will.map(|mut will| {
                    will.retain &= self.config.retain_available;
                    Box::new(will)
                });
                if receive_maximum.is_none() {
                    session.v5 = None;
                }
                let inbox = session.inbox.as_mut().unwrap();
                inbox.bridge_receive_maximum = receive_maximum;
                inbox.bridge_reset(bridge.local_clean, clean_incoming);
                self.filter_changes.reset(&lease.id);
                for filter in std::mem::take(&mut session.filters).keys() {
                    remove_filter(
                        &mut self.normal,
                        &mut self.shared,
                        &mut self.groups,
                        &mut self.dollar_roots,
                        &mut self.subscriptions,
                        &lease.id,
                        filter,
                    );
                }
                self.subscribe(&lease.id, filters, context, false, effects)
            }
            Operation::BridgeOnline {
                max_qos,
                receive_maximum,
                now,
            } => {
                session
                    .internal_bridge
                    .as_mut()
                    .expect("internal bridge session")
                    .online = true;
                session.max_qos = max_qos;
                let inbox = session.inbox.as_mut().unwrap();
                inbox.receive_maximum = receive_maximum;
                inbox.resume(|_, _| true, &self.config, now);
                Reply::NoChange
            }
            Operation::BridgeConnack {
                max_qos,
                receive_maximum,
            } => {
                session.max_qos = max_qos;
                let inbox = session.inbox.as_mut().unwrap();
                inbox.receive_maximum = receive_maximum;
                inbox.bridge_connack(&self.config);
                Reply::NoChange
            }
            Operation::BridgeOffline { now, graceful } => {
                let bridge = session
                    .internal_bridge
                    .as_mut()
                    .expect("internal bridge session");
                bridge.online = false;
                session.inbox.as_mut().unwrap().reset_bridge_mids();
                if bridge.lazy {
                    effects.push(Effect::BridgeOffline(session.epoch));
                }
                if let Some(will) = self.take_will(&lease.id, now)
                    && !graceful
                {
                    self.publish_will(will, now, effects);
                }
                Reply::NoChange
            }
            Operation::BridgeNotify(mut publication) => {
                // database.c: db__messages_easy_queue does not check the source write ACL.
                publication.packet.retain &= self.config.retain_available;
                let now = publication.now;
                let message = publication.into_message(session.publisher.clone());
                self.publish(message, now, effects);
                Reply::NoChange
            }
            Operation::BridgeMid => session
                .inbox
                .as_mut()
                .unwrap()
                .reserve_bridge_mid()
                .map_or(Reply::Full, Reply::BridgeMid),
            Operation::BridgeReleaseMid(id) => {
                session.inbox.as_mut().unwrap().release_bridge_mid(id);
                Reply::NoChange
            }
            Operation::BridgeRemove => {
                self.remove_session(&lease.id);
                Reply::NoChange
            }
            Operation::Subscribe(filters, _) => {
                let check_root_leaf = session.internal_bridge.is_none();
                let reply = self.subscribe(&lease.id, filters, context, check_root_leaf, effects);
                // handle_subscribe.c: handle__subscribe counts once per packet.
                self.persistence_changes += u64::from(matches!(reply, Reply::Subscribed(_)));
                reply
            }
            Operation::Unsubscribe(filters) | Operation::IotLifecycleUnsubscribe(filters, _) => {
                let lifecycle = self.iot_lifecycle.contains_key(&lease.epoch);
                let mut removed = iot_lifecycle::LifecycleTopics::default();
                let mut reason = R::SUCCESS;
                let mut reasons = if session.v5.is_some() {
                    Vec::with_capacity(filters.len())
                } else {
                    Vec::new()
                };
                for filter in filters {
                    let acl_allowed = acl.check(
                        &session.publisher,
                        &filter,
                        Access::Unsubscribe,
                        false,
                        None,
                    ) == AclDecision::Allow;
                    // handle_unsubscribe.c: handle__unsubscribe validates each
                    // filter in turn; earlier filters stay removed.
                    let Some((group, path)) = split_filter(&filter)
                        .filter(|(_, path)| validate_topic_filter(path).is_ok())
                    else {
                        return Reply::ProtocolError;
                    };
                    // subs.c: sub__remove leaves the previous reason alone if
                    // the top-level hierarchy itself was never created.
                    if !acl_allowed {
                        reason = R::NOT_AUTHORIZED;
                    } else if group.is_some()
                        || !path.starts_with('$')
                        || dollar_root(path) == "$SYS"
                        || self.dollar_roots.contains_key(dollar_root(path))
                    {
                        reason = R::NO_SUBSCRIPTION_EXISTED;
                    }
                    if acl_allowed && let Some(entry) = session.filters.remove(filter.as_str()) {
                        self.filter_changes.remove(&lease.id, entry.order);
                        reason = R::SUCCESS;
                        remove_filter(
                            &mut self.normal,
                            &mut self.shared,
                            &mut self.groups,
                            &mut self.dollar_roots,
                            &mut self.subscriptions,
                            &lease.id,
                            &filter,
                        );
                        if lifecycle {
                            removed.push(filter);
                        }
                    }
                    if session.v5.is_some() {
                        reasons.push(reason.0);
                    }
                }
                // handle_unsubscribe.c: handle__unsubscribe counts once per packet.
                self.persistence_changes += 1;
                if !removed.is_empty() {
                    self.log_iot_session(
                        &lease.id,
                        mqx_iot::logging::EventKind::Unsubscribe,
                        context.now,
                    );
                }
                self.lifecycle_subscriptions(&lease.id, context.now, false, removed, effects);
                Reply::Unsubscribed(reasons)
            }
            Operation::Receive(publication)
            | Operation::ReceiveAdmitted(publication)
            | Operation::ReceiveBirth { publication, .. } => {
                let publish = &publication.packet;
                let rejection = publish_rejection(&self.config, acl, session, publish);
                let qos = publish.qos;
                let id = publish.packet_id;
                if matches!(rejection, Some(Reply::ExternalAclError)) {
                    return Reply::ExternalAclError;
                }
                let rejection = rejection.or_else(|| {
                    mqtt_scope.as_ref()?;
                    let shadow = aws::shadow_topic(&publish.topic);
                    let (thing, _) = shadow.or_else(|| aws::jobs_topic(&publish.topic))?;
                    if qos == QoS::ExactlyOnce
                        || publish.retain
                        || shadow.is_some_and(|(_, path)| !aws::shadow_request(path))
                        || !acl.session_owns_shadow(session, thing)
                    {
                        Some(Reply::PublishReason(R::NOT_AUTHORIZED.0))
                    } else {
                        None
                    }
                });
                if let Some(Reply::PublishReason(reason)) = rejection {
                    if qos == QoS::AtLeastOnce || (qos == QoS::ExactlyOnce && session.v5.is_some())
                    {
                        if let Some(inbox) = &mut session.inbox {
                            inbox.credit_incoming();
                        } else if !admitted_local {
                            if reason == R::NOT_AUTHORIZED.0 {
                                self.log_iot_session(
                                    &lease.id,
                                    mqx_iot::logging::EventKind::PublishDenied,
                                    context.now,
                                );
                            }
                            return Reply::ReceiveLocal(None, reason);
                        }
                    }
                    if reason == R::NOT_AUTHORIZED.0 {
                        self.log_iot_session(
                            &lease.id,
                            mqx_iot::logging::EventKind::PublishDenied,
                            context.now,
                        );
                    }
                    return Reply::PublishReason(reason);
                }
                let message = publication.into_message(session.publisher.clone());
                // handle__accepted_publish: the message-in callback runs after
                // ACL checks but before quota, duplicate handling and PUBREL.
                let deferred =
                    !admitted_local && qos == QoS::AtLeastOnce && session.inbox.is_none();
                let copy = (birth && !deferred)
                    .then(|| message.sparkplug_certificate(self.config.retain_available));
                let reply = 'publish: {
                    if let Some(id) = id.filter(|_| !admitted_local) {
                        let Some(inbox) = &mut session.inbox else {
                            break 'publish Reply::ReceiveLocal(Some(message), R::SUCCESS.0);
                        };
                        if qos == QoS::ExactlyOnce {
                            if self.retained.changed.position != 0 {
                                message.identify(&mut self.last_publication);
                            }
                            let size = message.payload.len();
                            let fits = match inbox.incoming_bytes_for(id) {
                                None => self.queue_expiry.accepts(&self.config, size),
                                Some(previous) => {
                                    let max = self.config.storage.global_max_queued_bytes;
                                    max == 0
                                        || size <= previous
                                        || self
                                            .queue_expiry
                                            .bytes
                                            .saturating_add((size - previous) as u64)
                                            <= max
                                }
                            };
                            if !fits {
                                self.sys_counters.add(Metric::Dropped, 1);
                                break 'publish Reply::PublishReason(R::QUOTA_EXCEEDED.0);
                            }
                            break 'publish match inbox.receive(id, message, &self.config) {
                                Receive::Accepted => Reply::NoChange,
                                Receive::Quota => {
                                    self.sys_counters.add(Metric::Dropped, 1);
                                    if session.v5.is_some() {
                                        inbox.credit_incoming();
                                    }
                                    Reply::PublishReason(R::QUOTA_EXCEEDED.0)
                                }
                                Receive::Duplicate => Reply::ProtocolError,
                            };
                        }
                        if !inbox.can_publish_qos1(id, &self.config) {
                            self.sys_counters.add(Metric::Dropped, 1);
                            break 'publish Reply::PublishReason(R::QUOTA_EXCEEDED.0);
                        }
                    }
                    if let Some(scope) = mqtt_scope {
                        let reply =
                            self.apply_mqtt_service(lease, message, *scope, context, effects);
                        self.log_iot_publish_result(&lease.id, &reply, context.now);
                        return reply;
                    }
                    self.forward(message, context, effects, true)
                };
                if let Some(copy) = copy {
                    self.publish_with_verdicts(copy, context, effects);
                }
                if !deferred {
                    self.log_iot_publish_result(&lease.id, &reply, context.now);
                }
                reply
            }
            Operation::Release(id, _) => {
                let Some(inbox) = &mut session.inbox else {
                    return Reply::LocalInbox;
                };
                if let Some(message) = inbox.release(id) {
                    self.queue_expiry.update(session);
                    self.publish_application(message, context, effects, false);
                }
                Reply::NoChange
            }
            // handle_publish.c: handle__publish checks WRITE once. A local
            // inbox forwards an admitted PUBLISH, like db__message_release_incoming.
            Operation::Forward(message, _) => {
                let reply = self.forward(message, context, effects, false);
                self.log_iot_publish_result(&lease.id, &reply, context.now);
                reply
            }
            Operation::IotForward(message, _, scope) => {
                let reply = if aws::service_thing(&message.topic).is_some_and(|thing| {
                    acl.session_owns_shadow(session, thing)
                        && (session.publisher.device_target.is_none()
                            || acl.device_allows(
                                &session.publisher,
                                "iot:Publish",
                                "topic",
                                &message.topic,
                            ))
                }) {
                    self.apply_mqtt_service(lease, message, *scope, context, effects)
                } else {
                    Reply::PublishReason(R::NOT_AUTHORIZED.0)
                };
                self.log_iot_publish_result(&lease.id, &reply, context.now);
                reply
            }
            Operation::IotReceive(..) => unreachable!("normalized before match"),
            Operation::ForwardBirth {
                message,
                now: _,
                admitted,
            } => {
                let copy = message.sparkplug_certificate(self.config.retain_available);
                let reply = if admitted {
                    self.forward(message, context, effects, false)
                } else {
                    Reply::PublishReason(R::QUOTA_EXCEEDED.0)
                };
                self.publish_with_verdicts(copy, context, effects);
                self.log_iot_publish_result(&lease.id, &reply, context.now);
                reply
            }
            Operation::Ack(id, ack) => {
                let Some(inbox) = &mut session.inbox else {
                    return Reply::LocalInbox;
                };
                let nonce = if ack == Ack::Acknowledged && session.publisher.device_target.is_some()
                {
                    inbox.iot_direct_nonce(id)
                } else {
                    None
                };
                if inbox.ack(id, ack, &self.config) {
                    if let Some(nonce) = nonce {
                        effects.push(Effect::IotDirectAck(nonce));
                    }
                    self.persistence_changes += u64::from(ack.counts_for_persistence());
                    if inbox.has_outbound(&self.config) {
                        effects.push(Effect::Ready(lease.clone()));
                    }
                    Reply::NoChange
                } else {
                    Reply::ProtocolError
                }
            }
            Operation::NextOutbound(now) => {
                let Some(inbox) = &mut session.inbox else {
                    return Reply::LocalInbox;
                };
                if session.owner == Some(Owner::LOCAL) && session.internal_bridge.is_none() {
                    inbox.expire_before_qos0(now);
                }
                Reply::Outbound(inbox.next_outbound(&self.config, now))
            }
            Operation::ReserveOutbound(now) => {
                let Some(inbox) = &mut session.inbox else {
                    return Reply::LocalInbox;
                };
                if session.internal_bridge.is_none() {
                    inbox.expire_before_qos0(now);
                }
                if let Some(packet) = inbox.next_outbound(&self.config, now) {
                    effects.push(Effect::ReservedOutbound {
                        owner: session.epoch,
                        packet,
                    });
                    Reply::OutboundReserved
                } else {
                    Reply::NoChange
                }
            }
            Operation::ReserveOutboundPrefix(prefix) => {
                if !session.can_batch_outbound() {
                    return Reply::NoChange;
                }
                let owner = session.epoch;
                if session
                    .inbox
                    .as_mut()
                    .unwrap()
                    .reserve_outbound_prefix(prefix, |packet| {
                        effects.push(Effect::ReservedOutbound { owner, packet });
                    })
                {
                    Reply::OutboundReserved
                } else {
                    Reply::NoChange
                }
            }
            Operation::Authorize(_) => Reply::NoChange,
        }
    }

    fn forward(
        &mut self,
        message: Arc<Message>,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
        device_publish_checked: bool,
    ) -> Reply {
        Reply::PublishReason(
            self.publish_application(message, context, effects, device_publish_checked)
                .0,
        )
    }

    fn remove_session(&mut self, id: &Arc<str>) {
        let session = self.sessions.remove(id).unwrap();
        self.filter_changes.reset(id);
        if let Some(owner) = session.owner {
            Self::unindex_owner(
                &mut self.active_nodes,
                &mut self.active_users,
                owner,
                &session,
            );
        }
        if session
            .publisher
            .device_target
            .as_deref()
            .is_some_and(iot_authorizer::is_marker)
            && let Some(grants) = self.iot_authorizers.as_mut()
        {
            grants.remove(id);
        }
        self.queue_expiry.remove(&session);
        if !session.pending.is_empty() {
            self.pending_sessions.remove(id);
        }
        if let Some(bridge) = &session.internal_bridge {
            self.bridges.remove(&bridge.name);
        }
        if let Some(at) = session.expires {
            self.expirations.remove(&(at, session.epoch));
        }
        if let Some(at) = session.will_at {
            self.wills.remove(&(at, session.epoch));
        }
        for filter in session.filters.keys() {
            remove_filter(
                &mut self.normal,
                &mut self.shared,
                &mut self.groups,
                &mut self.dollar_roots,
                &mut self.subscriptions,
                id,
                filter,
            );
        }
    }

    fn subscribe(
        &mut self,
        id: &Arc<str>,
        filters: Vec<SubscriptionRequest>,
        context: VerdictContext<'_>,
        check_root_leaf: bool,
        effects: &mut Vec<Effect>,
    ) -> Reply {
        let acl = Acls::new(
            &self.acls,
            self.dynamic_security.as_ref(),
            &self.external_plugins,
            &self.verdicts,
            self.iot.as_deref().zip(self.config.iot.as_ref()),
            self.iot_authorizers.as_deref(),
            context,
        );
        let mut deliveries = DeliverySink {
            config: &self.config,
            queue_expiry: &mut self.queue_expiry,
            pending_sessions: &mut self.pending_sessions,
            verdicts: &self.verdicts,
            external_plugins: &self.external_plugins,
            effects,
            counters: &mut self.sys_counters,
            persistence_changes: &mut self.persistence_changes,
            storage_pressure: !self.storage_pressure.is_empty(),
        };
        let mut codes = Vec::with_capacity(filters.len());
        let lifecycle = self.iot_lifecycle.contains_key(&self.sessions[id].epoch);
        let mut accepted = iot_lifecycle::LifecycleTopics::default();
        for request in filters {
            let SubscriptionRequest {
                filter,
                qos,
                no_local,
                retain_as_published,
                retain_handling,
                identifier,
            } = request;
            let Some((group, path)) = split_filter(&filter) else {
                return Reply::ProtocolError;
            };
            if validate_topic_filter(path).is_err() {
                return Reply::ProtocolError;
            }
            let session = &self.sessions[id];
            match acl.session_check(session, &filter, Access::Subscribe) {
                AclDecision::Allow => {}
                AclDecision::Deny => {
                    codes.push(SubscribeReturnCode::Failure);
                    continue;
                }
                AclDecision::Error | AclDecision::Missing(_) => return Reply::ExternalAclError,
            }
            let subscription = Subscription {
                qos,
                bridge: session.bridge,
                no_local,
                retain_as_published,
                identifier,
            };
            let existed = session.filters.contains_key(filter.as_str());
            if !existed
                && subscription_limit(
                    self.config.storage,
                    self.subscriptions,
                    session.filters.len(),
                )
            {
                codes.push(SubscribeReturnCode::Failure);
                continue;
            }
            let mut retained_complete = true;
            let mut shared = None;
            if let Some(group) = group {
                // src/topic_tok.c: sub__topic_tokenise always puts shared
                // filters under the ordinary root, even for a '$' filter.
                let key = SharedKey {
                    name: group.into(),
                    filter: path.into(),
                };
                shared = Some(join_shared(
                    &mut self.shared,
                    &mut self.groups,
                    &mut self.last_subscription,
                    key,
                    &filter,
                    id,
                    subscription,
                ));
            } else {
                if !existed {
                    track_dollar_root(&mut self.dollar_roots, path);
                }
                self.normal.insert(path, id.clone(), subscription).unwrap();
                // retain.c: retain__queue skips shared filters; retained replay
                // does not use the No Local / Retain As Published delivery path.
                if retain_handling == 0 || retain_handling == 1 && !existed {
                    let max_age = self.config.retain_max_age;
                    retained_complete =
                        self.retained
                            .visit(path, context.now, check_root_leaf, max_age, |step| {
                                let message = match step {
                                    RetainedVisit::SourceExists(source) => {
                                        return self.sessions.contains_key(source);
                                    }
                                    RetainedVisit::Replay(message) => message,
                                };
                                if self.config.iot.is_some() && aws::reserved(&message.topic) {
                                    return true;
                                }
                                let session = &self.sessions[id];
                                let read = acl.session_check(session, &message.topic, Access::Read);
                                let (decision, check) = if read == AclDecision::Allow {
                                    (
                                        acl.retained_source(&self.config, message, None),
                                        PendingCheck::RetainedSource,
                                    )
                                } else {
                                    (read, PendingCheck::RetainedRead)
                                };
                                match decision {
                                    AclDecision::Error => return false,
                                    AclDecision::Deny => return true,
                                    _ => {}
                                }
                                deliveries.send(
                                    &mut self.sessions,
                                    id,
                                    Delivery {
                                        message: message.clone(),
                                        qos: outgoing_qos(message.qos, qos, &self.config),
                                        retain: true,
                                        dedup_id: None,
                                        subscription_identifier: identifier,
                                    },
                                    decision,
                                    check,
                                );
                                true
                            });
                    if !self.retained.has_messages() {
                        self.retain_sweep = None;
                    }
                }
            }
            let session = self.sessions.editing_filters(id).unwrap();
            if lifecycle {
                accepted.push(filter.as_str());
            }
            if let Some(entry) = session.filters.get_mut(filter.as_str()) {
                if entry.subscription != subscription {
                    entry.subscription = subscription;
                    let order = entry.order;
                    let (name, _) = session.filters.get_key_value(filter.as_str()).unwrap();
                    let rotation = shared.map_or(0, |(_, rank, _)| rank);
                    self.filter_changes
                        .set(id, name, order, rotation, subscription);
                }
            } else {
                increment_index_count(&mut self.subscriptions[usize::from(group.is_some())]);
                let (order, rotation, name) = shared.unwrap_or_else(|| {
                    self.last_subscription += 1;
                    (self.last_subscription, 0, Arc::from(filter))
                });
                self.filter_changes
                    .set(id, &name, order, rotation, subscription);
                session.filters.insert(
                    name,
                    IndexedSubscription {
                        order,
                        subscription,
                    },
                );
            }
            // handle_subscribe.c: if retained replay errors, the filter is
            // installed, earlier replay stays queued, and no SUBACK is sent.
            if !retained_complete {
                return Reply::RetainedAclError;
            }
            codes.push(SubscribeReturnCode::Success(qos));
        }
        if codes
            .iter()
            .any(|code| matches!(code, SubscribeReturnCode::Success(_)))
        {
            self.log_iot_session(id, mqx_iot::logging::EventKind::Subscribe, context.now);
        } else if !codes.is_empty() {
            self.log_iot_session(
                id,
                mqx_iot::logging::EventKind::SubscribeDenied,
                context.now,
            );
        }
        self.lifecycle_subscriptions(id, context.now, true, accepted, effects);
        Reply::Subscribed(codes)
    }

    // context.c: context__send_will checks ACL write at publication time.
    fn publish_will(&mut self, will: PendingWill, now: Duration, effects: &mut Vec<Effect>) {
        let decision = will.check(self.acl_at(VerdictContext::new(now)));
        match decision {
            AclDecision::Allow => {
                self.publish(will.into_message(), now, effects);
            }
            AclDecision::Missing(key) => {
                let size = will.packet.payload.len();
                if !self.queue_expiry.accepts(&self.config, size) {
                    self.sys_counters.add(Metric::Dropped, 1);
                    return;
                }
                if self.pending_wills.ordered.is_empty() {
                    effects.push(Effect::NeedVerdicts {
                        target: VerdictTarget::Will,
                        keys: vec![key],
                    });
                }
                self.queue_expiry.messages += 1;
                self.queue_expiry.bytes += size as u64;
                self.pending_wills.push(will);
            }
            AclDecision::Deny | AclDecision::Error => {}
        }
    }

    fn remove_pending_will(&mut self, id: u64) -> PendingWill {
        let will = self.pending_wills.ordered.remove(&id).unwrap();
        self.pending_wills.deadlines.remove(&(will.deadline(), id));
        self.queue_expiry.messages -= 1;
        self.queue_expiry.bytes -= will.packet.payload.len() as u64;
        will
    }

    fn publish(&mut self, message: Arc<Message>, now: Duration, effects: &mut Vec<Effect>) -> bool {
        self.publish_with_verdicts(message, VerdictContext::new(now), effects)
    }

    fn publish_with_verdicts(
        &mut self,
        message: Arc<Message>,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
    ) -> bool {
        if self.config.iot.is_some() && aws::reserved(&message.topic) {
            return false;
        }
        self.publish_routed(message, context, effects, false)
    }

    fn publish_routed(
        &mut self,
        message: Arc<Message>,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
        shadow: bool,
    ) -> bool {
        if message.expired(context.now) {
            return false;
        }
        let topic = &message.topic;
        let storage_pressure = !self.storage_pressure.is_empty();
        if self.retained.changed.position != 0 {
            message.identify(&mut self.last_publication);
        }
        self.last_message += 1;
        let mut router = Router {
            sessions: &mut self.sessions,
            acl: Acls::new(
                &self.acls,
                self.dynamic_security.as_ref(),
                &self.external_plugins,
                &self.verdicts,
                self.iot.as_deref().zip(self.config.iot.as_ref()),
                self.iot_authorizers.as_deref(),
                context,
            ),
            message: &message,
            shadow_thing: shadow.then(|| aws::broadcast_thing(topic).unwrap()),
            id: self.last_message,
            matched: false,
            deliveries: DeliverySink {
                config: &self.config,
                queue_expiry: &mut self.queue_expiry,
                pending_sessions: &mut self.pending_sessions,
                verdicts: &self.verdicts,
                external_plugins: &self.external_plugins,
                effects,
                counters: &mut self.sys_counters,
                persistence_changes: &mut self.persistence_changes,
                storage_pressure,
            },
        };
        // subs.c: sub__messages_queue searches the normal tree before shared.
        let _ = self
            .normal
            .for_each_match(topic, |id, sub| router.route(id, *sub, false));
        if !self.groups.is_empty() && !topic.starts_with('$') {
            let _ = self.shared.for_each_match(topic, |_, key| {
                let group = self.groups.get_mut(key).unwrap();
                // subs.c: subs__shared_process rotates even for an offline
                // subscriber or one denied by ACL; it never tries a fallback.
                let (id, member) = group.members.front().unwrap();
                router.route(id, member.subscription, true);
                if group.members.len() > 1 {
                    let id = id.clone();
                    let member = group.members.to_back(&id).unwrap();
                    self.last_subscription += 1;
                    member.order = self.last_subscription;
                    self.filter_changes.set(
                        &id,
                        &group.filter,
                        group.order,
                        member.order,
                        member.subscription,
                    );
                }
            });
        }
        let matched = router.matched;
        // MQExtended still routes retained publications live under pressure.
        if message.retain
            && (!storage_pressure || message.payload.is_empty())
            && self.retained_fits(topic, message.payload.len())
        {
            // retain.c: retain__store counts writes and clears outside $SYS.
            self.persistence_changes += u64::from(!topic.starts_with("$SYS"));
            self.store_retained(&message, context.now);
        }
        matched
    }
}

// A later will can expire before the ACL callback for the first one.
#[derive(Debug, Default)]
struct PendingWills {
    ordered: BTreeMap<u64, PendingWill>,
    deadlines: BTreeSet<(Duration, u64)>,
}

impl PendingWills {
    fn push(&mut self, will: PendingWill) {
        let id = self.ordered.last_key_value().map_or(0, |(&id, _)| id + 1);
        self.deadlines.insert((will.deadline(), id));
        self.ordered.insert(id, will);
    }

    fn front(&self) -> Option<&PendingWill> {
        self.ordered.first_key_value().map(|(_, will)| will)
    }

    fn next_expiry(&self) -> Option<Duration> {
        self.deadlines.first().map(|&(at, _)| at)
    }
}

// Persist just the original FIFO sequence. Rebuild both indexes while decoding.
impl Serialize for PendingWills {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.ordered.values())
    }
}

impl<'de> Deserialize<'de> for PendingWills {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Wills;
        impl<'de> serde::de::Visitor<'de> for Wills {
            type Value = PendingWills;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("pending wills in delivery order")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut wills = PendingWills::default();
                while let Some(will) = seq.next_element()? {
                    wills.push(will);
                }
                Ok(wills)
            }
        }
        deserializer.deserialize_seq(Wills)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingWill {
    source: Publisher,
    packet: LastWill,
    properties: Vec<PublishProperty>,
    expiry: u32,
    internal_bridge: bool,
    published_at: Duration,
}

impl PendingWill {
    fn deadline(&self) -> Duration {
        let start = self.published_at;
        let cap = start.saturating_add(crate::inbox::MAX_MESSAGE_AGE);
        Message::expiry(Duration::from_secs(start.as_secs()), self.expiry)
            .map_or(cap, |at| cap.min(at.saturating_add(Duration::from_secs(1))))
    }

    fn expired(&self, now: Duration) -> bool {
        self.deadline() <= now
    }

    fn check(&self, acl: Acls<'_>) -> AclDecision {
        if self.expired(acl.context.now) {
            AclDecision::Deny
        } else if self.internal_bridge {
            AclDecision::Allow
        } else {
            acl.check(&self.source, &self.packet.topic, Access::Write, false, None)
        }
    }

    fn into_message(self) -> Arc<Message> {
        let now = self.published_at;
        Message {
            publication_id: Default::default(),
            source: self.source,
            topic: self.packet.topic.into_boxed_str(),
            payload: self.packet.payload,
            qos: self.packet.qos,
            retain: self.packet.retain,
            properties: self.properties,
            expires: Message::expiry(Duration::from_secs(now.as_secs()), self.expiry),
            broker_expires: None,
        }
        .published(now)
    }
}

fn dollar_root(filter: &str) -> &str {
    filter.split('/').next().unwrap()
}

fn track_dollar_root(roots: &mut BTreeMap<Arc<str>, usize>, filter: &str) {
    if filter.starts_with('$') {
        let root = dollar_root(filter);
        if root != "$SYS" {
            if let Some(count) = roots.get_mut(root) {
                *count += 1;
            } else {
                roots.insert(Arc::from(root), 1);
            }
        }
    }
}

struct Router<'a> {
    sessions: &'a mut rows::Sessions,
    acl: Acls<'a>,
    message: &'a Arc<Message>,
    shadow_thing: Option<&'a str>,
    id: u64,
    matched: bool,
    deliveries: DeliverySink<'a>,
}

impl Router<'_> {
    fn route(&mut self, id: &Arc<str>, sub: Subscription, shared: bool) {
        self.matched = true;
        let session = &self.sessions[id];
        let message = self.message;
        if self.deliveries.config.iot.is_some()
            && aws::event_topic(&message.topic)
            && (message.source.id.as_ref() != aws::SERVICE_SOURCE
                || !session
                    .publisher
                    .device_target
                    .as_deref()
                    .is_some_and(|target| aws::certificate_principal(target).is_some()))
        {
            return;
        }
        if self
            .shadow_thing
            .is_some_and(|thing| !self.acl.session_owns_shadow(session, thing))
        {
            return;
        }
        if !matches_delivery(session, sub, &message.source.id, shared) {
            return;
        }
        let decision = self
            .acl
            .session_check(session, &message.topic, Access::Read);
        if matches!(decision, AclDecision::Deny | AclDecision::Error) {
            return;
        }
        let retain = (sub.bridge || sub.retain_as_published) && message.retain;
        let qos = outgoing_qos(message.qos, sub.qos, self.deliveries.config);
        let delivery = Delivery {
            message: message.clone(),
            qos,
            retain,
            // database.c: db__message_insert_outgoing does not suppress v5 copies.
            dedup_id: (!self.deliveries.config.allow_duplicate_messages
                && session.v5.is_none()
                && !retain)
                .then_some(crate::inbox::DedupId::Log(self.id)),
            subscription_identifier: sub.identifier,
        };
        self.deliveries
            .send(self.sessions, id, delivery, decision, PendingCheck::Read);
    }
}

struct DeliverySink<'a> {
    config: &'a BrokerConfig,
    queue_expiry: &'a mut QueueExpiry,
    pending_sessions: &'a mut PendingSessions,
    verdicts: &'a VerdictCache,
    external_plugins: &'a ExternalPlugins,
    effects: &'a mut Vec<Effect>,
    counters: &'a mut Values,
    persistence_changes: &'a mut u64,
    storage_pressure: bool,
}

impl DeliverySink<'_> {
    fn send(
        &mut self,
        sessions: &mut rows::Sessions,
        id: &Arc<str>,
        packet: Delivery,
        decision: AclDecision,
        check: PendingCheck,
    ) {
        let session = &sessions[id];
        let drop_offline = self.storage_pressure && !session.delivery_online();
        if (session.inbox.is_some()
            || !session.pending.is_empty()
            || matches!(decision, AclDecision::Missing(_)))
            && !self
                .queue_expiry
                .accepts(self.config, packet.message.payload_len())
        {
            self.counters.add(Metric::Dropped, 1);
            return;
        }
        match decision {
            AclDecision::Allow if session.pending.is_empty() || drop_offline => {
                if session.inbox.is_none() {
                    // Transient queues live only on the socket owner. Other
                    // brokers can replay SUBSCRIBE with cold headers alone.
                    if packet.message.publication_id.stored.is_none() {
                        self.effects.push(Effect::Deliver {
                            owner: session.epoch,
                            packet,
                        });
                    }
                    return;
                }
            }
            // Do not create an offline backlog of unresolved ACL checks either.
            AclDecision::Missing(_) if drop_offline => {}
            AclDecision::Deny | AclDecision::Error => return,
            decision => {
                // A stalled ACL gate must not bypass the configured message
                // and byte limits while later publications wait behind it.
                if (self.config.max_queued_messages != 0
                    && session.pending.len() >= self.config.max_queued_messages)
                    || (self.config.max_queued_bytes != 0
                        && session.pending_bytes >= self.config.max_queued_bytes)
                {
                    self.counters.add(Metric::Dropped, 1);
                    return;
                }
                let session = sessions.get_mut(id).unwrap();
                let check = match decision {
                    AclDecision::Allow => PendingCheck::Allowed,
                    AclDecision::Missing(key) => {
                        if session.pending.is_empty() {
                            self.pending_sessions.park(
                                session,
                                &packet.message,
                                key.clone(),
                                self.verdicts,
                                self.external_plugins,
                            );
                            self.effects.push(Effect::NeedVerdicts {
                                target: VerdictTarget::Session(session.owner),
                                keys: vec![key],
                            });
                        }
                        check
                    }
                    AclDecision::Deny | AclDecision::Error => unreachable!(),
                };
                let at = queue_message_expiry(&packet.message);
                increment_index_count(session.pending_deadlines.entry(at).or_default());
                session.pending_bytes = session
                    .pending_bytes
                    .saturating_add(packet.message.payload.len());
                session.pending.push_back(PendingDelivery { packet, check });
                self.queue_expiry.update(session);
                return;
            }
        }
        let session = sessions.get_mut(id).unwrap();
        deliver(
            session,
            packet,
            self.config,
            self.effects,
            self.counters,
            self.persistence_changes,
            self.storage_pressure,
        );
        self.queue_expiry.update(session);
    }
}

fn deliver(
    session: &mut Session,
    packet: Delivery,
    config: &BrokerConfig,
    effects: &mut Vec<Effect>,
    counters: &mut Values,
    persistence_changes: &mut u64,
    storage_pressure: bool,
) {
    let online = session.delivery_online();
    if let Some(inbox) = &mut session.inbox {
        let bridge = session.internal_bridge.as_ref();
        let queue = OfflineQueue {
            queue_qos0: bridge.is_some_and(|bridge| bridge.lazy),
            clean: bridge.is_some_and(|bridge| bridge.local_clean),
            pressure: storage_pressure,
        };
        match inbox.offer_with_offline(packet, online, session.max_qos, config, queue) {
            Offer::Ready => effects.push(Effect::Ready(Lease {
                id: session.publisher.id.clone(),
                epoch: session.epoch,
            })),
            Offer::FirstDrop => {
                counters.add(Metric::Dropped, 1);
                effects.push(Effect::QueueFull(session.publisher.id.clone()));
            }
            Offer::Dropped => counters.add(Metric::Dropped, 1),
            // database.c: db__message_insert_outgoing counts only queued inserts.
            Offer::Queued => {
                *persistence_changes += 1;
                // database.c: db__message_insert_outgoing arms a lazy bridge
                // only for a new insertion while its transport is offline.
                if !online && queue.queue_qos0 && session.owner.is_some() {
                    effects.push(Effect::BridgeQueued {
                        owner: session.epoch,
                        pending: inbox.outgoing_count(),
                    });
                }
            }
            Offer::Suppressed => {}
        }
    } else {
        effects.push(Effect::Deliver {
            owner: session.epoch,
            packet,
        });
    }
}

fn matches_delivery(session: &Session, sub: Subscription, source: &str, shared: bool) -> bool {
    shared || !(sub.bridge || sub.no_local) || session.publisher.id.as_ref() != source
}

fn publish_rejection(
    config: &BrokerConfig,
    acl: Acls<'_>,
    source: &Session,
    publish: &Publish,
) -> Option<Reply> {
    check_publish(config, acl, source, &publish.topic, publish.payload.len()).or_else(|| {
        publish
            .topic
            .starts_with(crate::control::PREFIX)
            .then_some(Reply::PublishReason(R::IMPLEMENTATION_SPECIFIC_ERROR.0))
    })
}

fn check_publish(
    config: &BrokerConfig,
    acl: Acls<'_>,
    source: &Session,
    topic: &str,
    payload_len: usize,
) -> Option<Reply> {
    // handle_publish.c: handle__publish checks size before write ACL.
    if publish_oversize(config, payload_len) {
        Some(Reply::PublishReason(R::PACKET_TOO_LARGE.0))
    } else {
        write_rejection(acl.session_check(source, topic, Access::Write))
    }
}

fn write_rejection(decision: AclDecision) -> Option<Reply> {
    match decision {
        AclDecision::Allow => None,
        AclDecision::Deny => Some(Reply::PublishReason(R::NOT_AUTHORIZED.0)),
        AclDecision::Error | AclDecision::Missing(_) => Some(Reply::ExternalAclError),
    }
}

fn publish_oversize(config: &BrokerConfig, payload_len: usize) -> bool {
    config.message_size_limit != 0 && payload_len > config.message_size_limit
}

#[derive(Clone, Copy)]
struct Acls<'a> {
    files: &'a BTreeMap<u64, Arc<AclFile>>,
    dynamic: Option<&'a DynamicSecurity>,
    plugins: &'a ExternalPlugins,
    cache: &'a VerdictCache,
    iot: Option<(&'a mqx_iot::Store, &'a (String, String))>,
    iot_authorizers: Option<&'a iot_authorizer::Grants>,
    context: VerdictContext<'a>,
}

impl<'a> Acls<'a> {
    fn new(
        files: &'a BTreeMap<u64, Arc<AclFile>>,
        dynamic: Option<&'a DynamicPolicy>,
        plugins: &'a ExternalPlugins,
        cache: &'a VerdictCache,
        iot: Option<(&'a mqx_iot::Store, &'a (String, String))>,
        iot_authorizers: Option<&'a iot_authorizer::Grants>,
        context: VerdictContext<'a>,
    ) -> Self {
        Self {
            files,
            dynamic: dynamic.map(|policy| policy.data.as_ref()),
            plugins,
            cache,
            iot,
            iot_authorizers,
            context,
        }
    }

    fn file_or_dynamic_allows(self, publisher: &Publisher, topic: &str, access: Access) -> bool {
        let id = &publisher.id;
        let username = publisher.username.as_deref();
        let file = || {
            self.files
                .get(&publisher.security)
                .map(|acl| acl.check(id, username, topic, access))
        };
        let order = publisher.dynamic_security;
        let dynamic = || {
            self.dynamic
                .and_then(|policy| policy.authorize(id, username, topic, access))
        };
        // All configured callbacks deferring means denial.
        crate::security_callbacks(order, file, dynamic)
            .unwrap_or(order.is_none() && publisher.external.is_none())
    }
}

fn outgoing_qos(publish: QoS, subscribe: QoS, config: &BrokerConfig) -> QoS {
    // subs.c: subs__send and retain.c: retain__process choose QoS at delivery.
    if config.upgrade_outgoing_qos || publish as u8 > subscribe as u8 {
        subscribe
    } else {
        publish
    }
}

fn increment_index_count(count: &mut usize) {
    debug_assert!(*count < usize::MAX, "derived index count must fit");
    *count = count.saturating_add(1);
}

fn remove_filter(
    normal: &mut SubscriptionIndex<Arc<str>, Subscription>,
    shared: &mut SubscriptionIndex<Arc<str>, SharedKey>,
    groups: &mut BTreeMap<SharedKey, SharedGroup>,
    dollar_roots: &mut BTreeMap<Arc<str>, usize>,
    subscriptions: &mut [usize; 2],
    id: &Arc<str>,
    filter: &str,
) {
    let (group, path) = split_filter(filter).unwrap();
    let count = &mut subscriptions[usize::from(group.is_some())];
    debug_assert!(*count > 0, "removed subscription must be counted");
    *count = count.saturating_sub(1);
    if let Some(group) = group {
        let key = SharedKey {
            name: group.into(),
            filter: path.into(),
        };
        let members = &mut groups.get_mut(&key).unwrap().members;
        members.remove(id).unwrap();
        if members.is_empty() {
            shared.remove(path, &key.name);
            groups.remove(&key);
        } else if members.len() < members.capacity() / 4 {
            // Release the hash table's spare capacity and cached removed nodes
            // after a large drop, not on every unsubscribe.
            members.shrink_to_fit();
        }
    } else {
        normal.remove(path, id);
        // subs.c: sub__remove keeps the top-level dollar entry even when
        // empty. Tracking only live roots prevents unbounded name residue.
        if path.starts_with('$')
            && let Some(count) = dollar_roots.get_mut(dollar_root(path))
        {
            *count -= 1;
            if *count == 0 {
                dollar_roots.remove(dollar_root(path));
            }
        }
    }
}

fn subscription_limit(limits: crate::StorageLimits, counts: [usize; 2], filters: usize) -> bool {
    (limits.max_subscriptions_per_client != 0 && filters >= limits.max_subscriptions_per_client)
        || (limits.global_max_subscriptions != 0
            && counts.iter().sum::<usize>() >= limits.global_max_subscriptions)
}

// src/topic_tok.c: sub__topic_tokenise. Its group-name wildcard check only
// applies to subscription, not publish, tokenization.
fn split_filter(filter: &str) -> Option<(Option<&str>, &str)> {
    if filter == "$share" {
        return None;
    }
    let Some(rest) = filter.strip_prefix("$share/") else {
        return Some((None, filter));
    };
    let (group, path) = rest.split_once('/')?;
    (!path.is_empty() && !group.contains(['+', '#'])).then_some((Some(group), path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use proptest::prelude::*;

    fn claim(id: Arc<str>, transient: bool) -> Command {
        make_claim(Owner::LOCAL, [0; 16], id, transient, None)
    }

    fn make_claim(
        owner: Owner,
        token: ClaimToken,
        id: Arc<str>,
        transient: bool,
        will: Option<LastWill>,
    ) -> Command {
        Command::Claim {
            owner,
            token,
            request: Claim {
                publisher: Publisher {
                    id,
                    username: None,
                    security: 1,
                    dynamic_security: None,
                    external: None,
                    device_target: None,
                },
                clean_start: transient,
                bridge: false,
                max_qos: QoS::ExactlyOnce,
                will,
                v5: None,
                now: Duration::ZERO,
                internal_bridge: None,
                dynamic_security_revision: None,
                verdicts: Vec::new(),
                username_verified: false,
                iot_authorization: None,
            },
        }
    }

    #[test]
    fn seeded_session_and_topic_churn_leaves_only_counters() {
        let seconds = Duration::from_secs;
        let config = Arc::new(BrokerConfig {
            retain_expiry_interval: Some(seconds(60)),
            ..BrokerConfig::default()
        });
        let mut state = State::new(config.clone());
        let mut seed = 0x4730_791d_8c55_a317_u64;
        for i in 0..128 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let now = seconds(i);
            let topic = format!("events/{i}");
            let dollar = format!("$root{i}/value");
            let shared = format!("$share/work/{topic}");
            let mut command = make_claim(
                Owner::LOCAL,
                [0; 16],
                format!("client-{i}").into(),
                false,
                Some(LastWill {
                    topic: format!("wills/{i}"),
                    payload: Bytes::from_static(b"offline"),
                    qos: QoS::AtLeastOnce,
                    retain: seed & 1 == 0,
                }),
            );
            let Command::Claim { request, .. } = &mut command else {
                unreachable!();
            };
            request.now = now;
            request.v5 = Some(SessionSettings {
                session_expiry: 30,
                receive_maximum: None,
                will_delay: 2,
                will_expiry: 3,
                will_properties: Vec::new(),
            });
            let Reply::Claimed { lease, .. } = state.apply(command).reply else {
                panic!("claim failed");
            };
            let filters = [&topic, &dollar, &shared]
                .into_iter()
                .map(|name| SubscriptionRequest::legacy((name.to_string(), QoS::ExactlyOnce)))
                .collect();
            assert!(matches!(
                state
                    .apply(Command::Act(
                        lease.clone(),
                        Operation::Subscribe(filters, now)
                    ))
                    .reply,
                Reply::Subscribed(_)
            ));
            if seed & 2 == 0 {
                assert_eq!(
                    state
                        .apply(Command::Act(
                            lease.clone(),
                            Operation::Unsubscribe(vec![dollar.clone(), shared]),
                        ))
                        .reply,
                    Reply::Unsubscribed(vec![R::SUCCESS.0; 2])
                );
            }
            state.apply(Command::Act(
                lease.clone(),
                Operation::Disconnect {
                    now,
                    graceful: seed & 4 == 0,
                    expiry: None,
                },
            ));

            let mut effects = Vec::new();
            for qos in [QoS::AtLeastOnce, QoS::ExactlyOnce] {
                let expiry = (seed & 8 == 0).then_some(now + seconds(20));
                let mut message = retained_test_message(&topic, expiry);
                message.qos = qos;
                state.publish(message.published(now), now, &mut effects);
            }
            assert!(
                state.sessions[&lease.id]
                    .inbox
                    .as_ref()
                    .unwrap()
                    .outgoing_count()
                    >= 2
            );
            if seed & 16 == 0 {
                let mut tombstone = retained_test_message(&topic, None);
                tombstone.payload = Bytes::new();
                state.publish(tombstone.published(now), now, &mut effects);
            }
            // Clearing an absent topic must not turn its name into durable state.
            let mut tombstone = retained_test_message(&format!("{dollar}/absent"), None);
            tombstone.payload = Bytes::new();
            state.publish(tombstone.published(now), now, &mut effects);
        }

        state.apply(Command::Expire(seconds(200)));
        state.apply(Command::Expire(
            seconds(4000) + crate::inbox::MAX_MESSAGE_AGE,
        ));
        let fresh = State {
            last_epoch: state.last_epoch,
            last_message: state.last_message,
            last_subscription: state.last_subscription,
            sys_counters: state.sys_counters,
            ..State::new(config)
        };
        assert_eq!(state.normal, fresh.normal);
        assert_eq!(state.shared, fresh.shared);
        assert_eq!(state.retained, Retained::default());
        assert!(state.queue_expiry.sessions.is_empty());
        assert!(state.pending_verdicts(seconds(4000)).is_empty());
        assert_eq!(state.snapshot(), fresh.snapshot());
    }

    #[test]
    fn removed_dollar_root_behaves_like_a_never_created_root() {
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let mut connect = claim("client".into(), false);
        let Command::Claim { request, .. } = &mut connect else {
            unreachable!();
        };
        request.v5 = Some(SessionSettings {
            session_expiry: 0,
            receive_maximum: None,
            will_delay: 0,
            will_expiry: 0,
            will_properties: Vec::new(),
        });
        let Reply::Claimed { lease, .. } = state.apply(connect).reply else {
            panic!("claim failed");
        };
        state.apply(Command::Act(
            lease.clone(),
            Operation::Subscribe(
                ["$root/one", "$root/two"]
                    .map(|filter| SubscriptionRequest::legacy((filter.into(), QoS::AtMostOnce)))
                    .into(),
                Duration::ZERO,
            ),
        ));
        let snapshot = state.snapshot();
        state.restore(&snapshot).unwrap();
        let unsubscribe = |state: &mut State, filter: &str| {
            state
                .apply(Command::Act(
                    lease.clone(),
                    Operation::Unsubscribe(vec![filter.into()]),
                ))
                .reply
        };
        assert_eq!(
            unsubscribe(&mut state, "$root/one"),
            Reply::Unsubscribed(vec![R::SUCCESS.0])
        );
        assert_eq!(
            unsubscribe(&mut state, "$root/one"),
            Reply::Unsubscribed(vec![R::NO_SUBSCRIPTION_EXISTED.0])
        );
        assert_eq!(
            unsubscribe(&mut state, "$root/two"),
            Reply::Unsubscribed(vec![R::SUCCESS.0])
        );
        assert_eq!(
            unsubscribe(&mut state, "$root/two"),
            Reply::Unsubscribed(vec![R::SUCCESS.0])
        );
        assert!(state.dollar_roots.is_empty());
    }

    #[test]
    fn retained_demand_skips_repeats_but_allows_unsubscribe_then_subscribe() {
        let mut state = State::default();
        state.track_entry(1);
        let Reply::Claimed { lease, .. } = state.apply(claim("watch".into(), false)).reply else {
            panic!("claim failed");
        };
        let mut request = SubscriptionRequest::legacy(("sensor/#".into(), QoS::AtLeastOnce));
        request.retain_handling = 1;
        let subscribe = Operation::Subscribe(vec![request], Duration::ZERO);
        state.apply(Command::Act(lease.clone(), subscribe.clone()));
        let msg = retained_test_message("sensor/value", None).published(Duration::ZERO);
        state.store_retained(&msg, Duration::ZERO);
        state.materialized(1).unwrap();
        let repeat = Command::Act(lease.clone(), subscribe.clone());
        assert!(state.plan_reads(&repeat, Owner::LOCAL).messages.is_empty());
        let batch = Command::Batch(vec![BatchEntry::Act(Mutations {
            lease,
            operations: vec![Operation::Unsubscribe(vec!["sensor/#".into()]), subscribe],
        })]);
        assert_eq!(state.plan_reads(&batch, Owner::LOCAL).messages.len(), 1);
    }

    #[test]
    fn retained_replay_over_budget_does_not_fetch_or_deliver_an_empty_body() {
        let mut state = State::new(Arc::new(BrokerConfig {
            storage: crate::StorageLimits {
                global_max_queued_bytes: 7,
                ..Default::default()
            },
            ..Default::default()
        }));
        state.track_entry(1);
        let Reply::Claimed { lease, .. } = state.apply(claim("watch".into(), false)).reply else {
            panic!("claim failed");
        };
        let msg = retained_test_message("sensor/value", None).published(Duration::ZERO);
        state.store_retained(&msg, Duration::ZERO);
        state.materialized(1).unwrap();
        let command = Command::Act(
            lease,
            Operation::Subscribe(
                vec![SubscriptionRequest::legacy((
                    "sensor/#".into(),
                    QoS::AtLeastOnce,
                ))],
                Duration::ZERO,
            ),
        );
        assert!(state.plan_reads(&command, Owner::LOCAL).messages.is_empty());
        assert!(matches!(state.apply(command).reply, Reply::Subscribed(_)));
        assert_eq!(state.storage_metrics().queued_messages, 0);
        assert_eq!(state.storage_metrics().retained_bytes, 8);
    }

    #[test]
    fn retained_sweeps_reclaim_cold_bodies_and_reuse_quota_without_subscribers() {
        let seconds = Duration::from_secs;
        let mut state = State::new(Arc::new(BrokerConfig {
            retain_expiry_interval: Some(seconds(5)),
            retain_max_age: Some(seconds(8)),
            storage: crate::StorageLimits {
                global_max_retained_messages: 2,
                global_max_retained_bytes: 16,
                ..Default::default()
            },
            ..Default::default()
        }));
        for cycle in 0..32 {
            let start = cycle * 10;
            let pos = start as i64 + 1;
            state.track_entry(pos);
            for (topic, expiry) in [("early", Some(seconds(start + 3))), ("normal", None)] {
                assert!(state.retained_fits(topic, 8));
                let msg = retained_test_message(topic, expiry).published(seconds(start));
                state.store_retained(&msg, seconds(start));
            }
            state.materialized(pos).unwrap();
            assert_eq!(state.storage_metrics().retained_bytes, 16);
            assert!(!state.retained_fits("third", 1));
            assert!(!state.retained_fits("normal", 9));
            assert!(state.retained_fits("normal", 8));
            assert!(state.retained_fits("normal", 0));
            for (elapsed, count) in [(5, 1), (10, 0)] {
                let now = seconds(start + elapsed);
                let tick = Command::AdvanceClock {
                    previous: state.clock,
                    now,
                };
                assert!(state.plan_reads(&tick, Owner::LOCAL).messages.is_empty());
                state.track_entry(pos + elapsed as i64);
                state.apply(tick);
                assert_eq!(state.retained.count(), count);
                assert_eq!(state.retained.bytes(), count * 8);
                assert!(state.retained.get("early").is_none());
            }
            assert!(state.retain_sweep.is_none());
            assert_eq!(
                state.storage_metrics().retained_expirations,
                2 * (cycle + 1)
            );
        }
    }

    #[test]
    fn replacing_filters_at_capacity_and_reclaiming_session_and_queue_slots() {
        let mut state = State::new(Arc::new(BrokerConfig {
            global_max_clients: 2,
            storage: crate::StorageLimits {
                max_subscriptions_per_client: 2,
                global_max_subscriptions: 3,
                global_max_queued_messages: 2,
                global_max_queued_bytes: 16,
                ..Default::default()
            },
            ..Default::default()
        }));
        let mut open = |name: &str| {
            let Reply::Claimed { lease, .. } = state.apply(claim(name.into(), false)).reply else {
                panic!()
            };
            lease
        };
        let a = open("a");
        let b = open("b");
        assert_eq!(state.apply(claim("c".into(), false)).reply, Reply::Full);
        let qos = QoS::AtLeastOnce;
        let subscribe = |state: &mut State, lease: &Lease, filter: &str| {
            state
                .apply(Command::Act(
                    lease.clone(),
                    Operation::Subscribe(
                        vec![SubscriptionRequest::legacy((filter.to_owned(), qos))],
                        Duration::ZERO,
                    ),
                ))
                .reply
        };
        let success = Reply::Subscribed(vec![SubscribeReturnCode::Success(qos)]);
        let failure = Reply::Subscribed(vec![SubscribeReturnCode::Failure]);
        assert_eq!(subscribe(&mut state, &a, "events"), success);
        assert_eq!(subscribe(&mut state, &a, "$share/g/other"), success);
        assert_eq!(subscribe(&mut state, &a, "more"), failure);
        assert_eq!(subscribe(&mut state, &b, "events"), success);
        assert_eq!(subscribe(&mut state, &b, "more"), failure);
        assert_eq!(subscribe(&mut state, &a, "events"), success);
        state.apply(Command::Act(
            a.clone(),
            Operation::Unsubscribe(vec!["$share/g/other".into()]),
        ));
        assert_eq!(subscribe(&mut state, &b, "more"), success);
        for lease in [a.clone(), b] {
            state.apply(Command::Act(
                lease,
                Operation::Disconnect {
                    now: Duration::ZERO,
                    expiry: None,
                    graceful: true,
                },
            ));
        }
        for _ in 0..12 {
            state.publish(
                retained_test_message("events", None).published(Duration::ZERO),
                Duration::ZERO,
                &mut Vec::new(),
            );
        }
        assert_eq!(state.storage_metrics().queued_messages, 2);
        assert_eq!(state.storage_metrics().queued_bytes, 16);
        state.remove_session(&a.id);
        assert_eq!(state.storage_metrics().queued_messages, 1);
        assert_eq!(state.storage_metrics().queued_bytes, 8);
        assert!(matches!(
            state.apply(claim("c".into(), false)).reply,
            Reply::Claimed { .. }
        ));
    }

    #[test]
    fn retained_sweep_rebases_after_a_backward_clock_step() {
        let seconds = Duration::from_secs;
        let mut state = State::new(Arc::new(BrokerConfig {
            retain_expiry_interval: Some(seconds(60)),
            ..BrokerConfig::default()
        }));
        let ahead = seconds(365 * 24 * 3600);
        for (topic, now, ttl) in [
            ("future", ahead, None),
            ("present", seconds(20), Some(seconds(35))),
        ] {
            state.publish(
                retained_test_message(topic, ttl).published(now),
                now,
                &mut Vec::new(),
            );
        }
        let now = seconds(30);
        assert!(state.expiry_due(now));
        state.apply(Command::Expire(now));
        assert_eq!(state.next_expiry(), Some(seconds(90)));
        assert!(state.retained.get("present").is_some());
        state.apply(Command::Expire(seconds(90)));
        assert!(state.retained.get("future").is_some());
        assert!(state.retained.get("present").is_none());
    }

    #[test]
    fn abandoned_import_releases_claims_after_its_last_part() {
        let seconds = Duration::from_secs;
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        for offset in 0..2 {
            assert_eq!(
                state
                    .apply(Command::ImportPersistence {
                        offset,
                        bytes: Bytes::from_static(b"x"),
                        finish: None,
                        now: seconds(30 + 120 * offset as u64),
                    })
                    .reply,
                Reply::PersistenceStaged
            );
        }
        let snapshot = state.snapshot();
        state.restore(&snapshot).unwrap();
        let client = |now| {
            let mut connect = claim("new-client".into(), true);
            let Command::Claim { request, .. } = &mut connect else {
                unreachable!();
            };
            request.now = now;
            connect
        };
        assert_eq!(state.apply(client(seconds(3749))).reply, Reply::Stale);
        assert!(state.expiry_due(seconds(3750)));
        state.apply(Command::Expire(seconds(3750)));
        assert!(matches!(
            state.apply(client(seconds(3750))).reply,
            Reply::Claimed { .. }
        ));
        assert!(state.pending_import.is_none());
    }

    #[test]
    fn zero_byte_import_parts_do_not_accumulate() {
        let mut state = State::default();
        for bytes in [Bytes::from_static(b"x"), Bytes::new(), Bytes::new()] {
            let offset = usize::from(bytes.is_empty());
            assert_eq!(
                state
                    .apply(Command::ImportPersistence {
                        offset,
                        bytes,
                        finish: None,
                        now: Duration::ZERO,
                    })
                    .reply,
                Reply::PersistenceStaged
            );
        }
        let snapshot = state.snapshot();
        state.restore(&snapshot).unwrap();
        assert_eq!(
            state.pending_import.unwrap().parts,
            [Bytes::from_static(b"x")]
        );
    }

    #[test]
    fn clockless_lease_loss_survives_snapshot_revival_and_retirement() {
        let seconds = Duration::from_secs;
        let config = Arc::new(BrokerConfig::default());
        let mut state = State::new(config.clone());
        let owner = Owner {
            node: 7,
            incarnation: [7; 16],
        };
        state.apply(Command::Boot {
            owner,
            previous: None,
            now: Duration::ZERO,
        });
        let mut claim = make_claim(
            owner,
            [0; 16],
            "offline".into(),
            false,
            Some(LastWill {
                topic: "offline/will".into(),
                payload: Bytes::from_static(b"lost"),
                qos: QoS::AtLeastOnce,
                retain: true,
            }),
        );
        let Command::Claim { request, .. } = &mut claim else {
            unreachable!()
        };
        request.v5 = Some(SessionSettings {
            session_expiry: 10,
            receive_maximum: None,
            will_delay: 5,
            will_expiry: 0,
            will_properties: Vec::new(),
        });
        let Reply::Claimed { lease, .. } = state.apply(claim).reply else {
            panic!("expected a pre-clock session");
        };
        assert!(state.node_event(5, owner.node, true, None).is_empty());
        assert!(state.nodes[&owner.node].down);
        assert_eq!(state.next_expiry(), None);
        state.node_event(6, owner.node, false, Some(seconds(10_000)));
        state.remove_retired_storage_pressure(&BTreeSet::from([owner.node]));

        let mut restored = State::new(config);
        restored.restore(&state.snapshot()).unwrap();
        let advance = |previous: Option<u64>, now| Command::AdvanceClock {
            previous: previous.map(seconds),
            now: seconds(now),
        };
        let started = restored.apply(advance(None, 100));
        assert!(started.effects.contains(&Effect::Takeover(lease.epoch)));
        assert!(restored.retained.get("offline/will").is_none());
        assert_eq!(restored.next_expiry(), Some(seconds(105)));

        for stale in [advance(None, 10_000), advance(Some(100), 99)] {
            assert!(restored.apply(stale).effects.is_empty());
            assert_eq!(restored.clock, Some(seconds(100)));
            assert_eq!(restored.next_expiry(), Some(seconds(105)));
        }
        restored.apply(advance(Some(100), 105));
        assert!(restored.retained.get("offline/will").is_some());
        assert_eq!(restored.next_session_expiry(), Some(seconds(111)));
        restored.apply(advance(Some(105), 110));
        assert!(restored.sessions.contains_key("offline"));
        restored.apply(advance(Some(110), 111));
        assert!(!restored.sessions.contains_key("offline"));
    }

    #[test]
    fn retired_node_down_fences_sessions_without_recreating_the_node() {
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let owner = Owner {
            node: 7,
            incarnation: [7; 16],
        };
        state.apply(Command::Boot {
            owner,
            previous: None,
            now: Duration::ZERO,
        });
        let reply = state.apply(make_claim(owner, [0; 16], "client".into(), true, None));
        let Reply::Claimed { lease, .. } = reply.reply else {
            panic!("claim failed");
        };
        assert!(state.remove_retired_storage_pressure(&BTreeSet::from([owner.node])));
        assert!(state.incarnation(owner.node).is_none());
        let time = Duration::from_secs(10);
        let effects = state.node_event(1, owner.node, true, Some(time));
        assert!(effects.contains(&Effect::Takeover(lease.epoch)));
        assert!(!state.nodes.contains_key(&owner.node));
        assert_eq!(
            state
                .apply(make_claim(owner, [0; 16], "client".into(), true, None))
                .reply,
            Reply::Stale
        );
    }

    #[test]
    fn active_session_indexes_survive_snapshot_takeover_and_node_loss() {
        let config = Arc::new(BrokerConfig::default());
        let mut state = State::new(config.clone());
        let old = Owner {
            node: 3,
            incarnation: [3; 16],
        };
        let new = Owner {
            node: 7,
            incarnation: [7; 16],
        };
        for owner in [old, new] {
            state.apply(Command::Boot {
                owner,
                previous: None,
                now: Duration::ZERO,
            });
        }
        let connect = |state: &mut State, owner, id: &str, user: &str| {
            let mut command = make_claim(owner, [0; 16], id.into(), false, None);
            let Command::Claim { request, .. } = &mut command else {
                unreachable!();
            };
            request.publisher.username = Some(user.into());
            let Reply::Claimed { lease, .. } = state.apply(command).reply else {
                panic!("claim failed");
            };
            lease
        };
        let z = connect(&mut state, old, "z", "alice");
        let a = connect(&mut state, old, "a", "alice");
        connect(&mut state, old, "moved", "old-user");
        let moved = connect(&mut state, new, "moved", "new-user");
        assert!(!state.active_users.contains_key("old-user"));
        assert_eq!(
            state.active_users["alice"],
            BTreeSet::from([a.id.clone(), z.id.clone()])
        );

        let mut restored = State::new(config);
        restored.restore(&state.snapshot()).unwrap();
        assert_eq!(restored.active_nodes, state.active_nodes);
        assert_eq!(restored.active_users, state.active_users);
        for broker in [&mut state, &mut restored] {
            assert_eq!(
                broker
                    .owned_leases(old)
                    .map(|(id, epoch)| (id.as_ref(), epoch))
                    .collect::<Vec<_>>(),
                [("a", a.epoch), ("z", z.epoch)]
            );
            assert_eq!(
                broker.node_event(1, old.node, true, Some(Duration::ZERO)),
                [Effect::Takeover(a.epoch), Effect::Takeover(z.epoch)]
            );
            assert!(!broker.active_nodes.contains_key(&old.node));
            assert!(!broker.active_users.contains_key("alice"));
            assert_eq!(
                broker.owned_leases(new).next(),
                Some((&moved.id, moved.epoch))
            );
        }
        assert_eq!(restored.snapshot(), state.snapshot());
    }

    #[test]
    fn subscription_gauges_follow_replacement_unsubscribe_and_restore() {
        let config = Arc::new(BrokerConfig::default());
        let mut state = State::new(config.clone());
        let Reply::Claimed { lease, .. } = state.apply(claim("collector".into(), false)).reply
        else {
            panic!("claim failed");
        };
        for filter in [
            "normal",
            "$share/group/shared",
            "normal",
            "$share/group/shared",
        ] {
            assert!(matches!(
                state
                    .apply(Command::Act(
                        lease.clone(),
                        Operation::Subscribe(
                            vec![SubscriptionRequest::legacy((
                                filter.into(),
                                QoS::AtLeastOnce
                            ))],
                            Duration::ZERO,
                        ),
                    ))
                    .reply,
                Reply::Subscribed(_)
            ));
        }
        let counts = |broker: &State| {
            let mut values = Values::default();
            broker.gauges(&mut values);
            [
                values.get(Metric::Subscriptions),
                values.get(Metric::SharedSubscriptions),
            ]
        };
        assert_eq!(counts(&state), [1, 1]);
        let mut restored = State::new(config.clone());
        restored.restore(&state.snapshot()).unwrap();
        assert_eq!(counts(&restored), counts(&state));

        let mut native = State::new(config);
        assert!(
            native.restore_persistence(state.persistent_snapshot(Duration::ZERO), Duration::ZERO)
        );
        assert_eq!(counts(&native), [1, 0]);
        restored.apply(Command::Act(
            lease.clone(),
            Operation::Unsubscribe(vec!["$share/group/shared".into()]),
        ));
        assert_eq!(counts(&restored), [1, 0]);
        restored.remove_session(&lease.id);
        assert_eq!(counts(&restored), [0, 0]);
    }

    #[test]
    fn queue_expiry_sweeps_active_offline_and_incoming_without_traffic() {
        let mut state = State::new(Arc::new(BrokerConfig {
            max_inflight_messages: 2,
            persistent_client_expiration: None,
            ..BrokerConfig::default()
        }));
        let claim_client =
            |state: &mut State, id: &str| match state.apply(claim(id.into(), false)).reply {
                Reply::Claimed { lease, .. } => lease,
                reply => panic!("expected claim, got {reply:?}"),
            };
        let active = claim_client(&mut state, "active");
        let offline = claim_client(&mut state, "offline");
        let publisher = claim_client(&mut state, "publisher");
        for lease in [&active, &offline] {
            state.apply(Command::Act(
                lease.clone(),
                Operation::Subscribe(
                    vec![SubscriptionRequest::legacy((
                        "queue".into(),
                        QoS::AtLeastOnce,
                    ))],
                    Duration::ZERO,
                ),
            ));
        }
        state.apply(Command::Act(
            offline.clone(),
            Operation::Disconnect {
                now: Duration::ZERO,
                graceful: true,
                expiry: None,
            },
        ));
        let publish = |state: &mut State, topic: &str, qos, id, payload, now| {
            state.apply(Command::Act(
                publisher.clone(),
                Operation::Receive(Publication::legacy(
                    Publish {
                        dup: false,
                        qos,
                        retain: false,
                        topic: topic.into(),
                        packet_id: PacketId::new(id),
                        payload: Bytes::from_static(payload),
                    },
                    now,
                )),
            ));
        };
        let cutoff = crate::inbox::MAX_MESSAGE_AGE;
        assert_eq!(state.next_expiry(), None);
        for id in 1..=3 {
            publish(
                &mut state,
                "queue",
                QoS::AtLeastOnce,
                id,
                b"old",
                Duration::ZERO,
            );
        }
        let reserved = state.apply(Command::Act(
            active.clone(),
            Operation::NextOutbound(Duration::ZERO),
        ));
        assert!(matches!(
            reserved.reply,
            Reply::Outbound(Some(Outbound::Publish { id: Some(id), .. })) if id.get() == 1
        ));
        publish(
            &mut state,
            "incoming",
            QoS::ExactlyOnce,
            99,
            b"old",
            Duration::ZERO,
        );
        let one_hour = Duration::from_secs(3600);
        publish(&mut state, "queue", QoS::AtLeastOnce, 4, b"fresh", one_hour);
        assert_eq!(state.next_expiry(), Some(cutoff));

        let expired = state.apply(Command::Expire(cutoff));
        assert!(expired.effects.contains(&Effect::Ready(active.clone())));
        for lease in [&active, &offline, &publisher] {
            let mut payloads = Vec::new();
            state.sessions[&lease.id]
                .inbox
                .as_ref()
                .unwrap()
                .visit_messages(|message| payloads.push(message.payload.clone()));
            if lease == &publisher {
                assert!(payloads.is_empty());
            } else {
                assert_eq!(payloads, [Bytes::from_static(b"fresh")]);
            }
        }
        let held = PacketId::new(1).unwrap();
        assert!(
            state.sessions[&active.id]
                .inbox
                .as_ref()
                .unwrap()
                .in_flight(held)
        );
        assert_eq!(
            state
                .apply(Command::Act(
                    publisher,
                    Operation::Release(PacketId::new(99).unwrap(), cutoff),
                ))
                .reply,
            Reply::NoChange
        );
        let next = state.apply(Command::Act(
            active.clone(),
            Operation::NextOutbound(cutoff),
        ));
        assert!(matches!(
            next.reply,
            Reply::Outbound(Some(Outbound::Publish { id: Some(id), .. })) if id.get() == 4
        ));
        assert_eq!(
            state
                .apply(Command::Act(active, Operation::Ack(held, Ack::Expired)))
                .reply,
            Reply::NoChange
        );
        state.apply(Command::Expire(cutoff + one_hour));
        assert_eq!(state.next_expiry(), None);
    }

    #[test]
    fn database_restore_rebuilds_queue_expiry_without_replacing_the_saved_tick() {
        let config = Arc::new(BrokerConfig::default());
        let mut state = State::new(config.clone());
        for id in ["idle", "inbox", "pending"] {
            assert!(matches!(
                state.apply(claim(id.into(), false)).reply,
                Reply::Claimed { .. }
            ));
        }
        let hours = |n: u64| Duration::from_secs(n * 3600);
        let delivery = |at| Delivery {
            message: Arc::new(Message {
                broker_expires: Some(at),
                ..retained_test_message("queue", None)
            }),
            qos: QoS::AtLeastOnce,
            retain: false,
            dedup_id: None,
            subscription_identifier: 0,
        };
        state.sessions.get_mut("pending").unwrap().pending.extend([
            PendingDelivery {
                packet: delivery(hours(3)),
                check: PendingCheck::Allowed,
            },
            PendingDelivery {
                packet: delivery(hours(2)),
                check: PendingCheck::Allowed,
            },
        ]);
        let inbox = state
            .sessions
            .get_mut("inbox")
            .unwrap()
            .inbox
            .as_mut()
            .unwrap();
        assert_eq!(
            inbox.offer(delivery(hours(4)), false, QoS::ExactlyOnce, &config),
            Offer::Queued
        );

        state.queue_expiry.at = Some(hours(1));
        let bytes = state.snapshot();
        let mut restored = State::new(config);
        restored.restore(&bytes).unwrap();
        assert_eq!(restored.queue_expiry.at, Some(hours(1)));
        assert_eq!(
            restored.queue_expiry.sessions,
            BTreeMap::from([("inbox".into(), hours(4)), ("pending".into(), hours(2))])
        );
        assert_eq!(restored.snapshot(), bytes);
        restored.apply(Command::AdvanceClock {
            previous: None,
            now: hours(1),
        });
        assert_eq!(restored.queue_expiry.at, Some(hours(2)));
        restored.apply(Command::AdvanceClock {
            previous: Some(hours(1)),
            now: hours(2),
        });
        assert_eq!(restored.sessions["pending"].pending.len(), 1);
        assert_eq!(restored.queue_expiry.at, Some(hours(3)));
    }

    #[test]
    fn snapshot_preserves_base_publications_across_fanout() {
        const FANOUT: usize = 16;
        const PAYLOAD: usize = 16 * 1024;
        let config = Arc::new(BrokerConfig::default());
        let mut state = State::new(config.clone());
        // Independently published equal messages must not collapse into one.
        let message = Arc::new(Message {
            payload: Bytes::from(vec![42; PAYLOAD]),
            broker_expires: Some(Duration::from_secs(3600)),
            ..retained_test_message("queue", None)
        });
        let other = Arc::new((*message).clone());
        state.store_retained(&message, Duration::ZERO);
        for n in 0..=FANOUT {
            let id: Arc<str> = format!("subscriber-{n:02}").into();
            assert!(matches!(
                state.apply(claim(id.clone(), false)).reply,
                Reply::Claimed { .. }
            ));
            let inbox = state.sessions.get_mut(&id).unwrap().inbox.as_mut().unwrap();
            let packet = if n == FANOUT { &other } else { &message };
            let online = n % 2 == 0;
            let offer = inbox.offer(
                Delivery {
                    message: packet.clone(),
                    qos: QoS::AtLeastOnce,
                    retain: false,
                    dedup_id: None,
                    subscription_identifier: n as u32,
                },
                online,
                QoS::ExactlyOnce,
                &config,
            );
            let expected = if online { Offer::Ready } else { Offer::Queued };
            assert_eq!(offer, expected);
        }
        state.rebuild_queue_expiry();

        let bytes = state.snapshot();
        assert!(bytes.len() < 3 * PAYLOAD, "fanout repeated the publication");
        let mut restored = State::new(config);
        restored.restore(&bytes).unwrap();
        let mut messages = Vec::new();
        for session in restored.sessions.values() {
            session
                .inbox
                .as_ref()
                .unwrap()
                .visit_messages(|message| messages.push(message.clone()));
        }
        assert_eq!(messages.len(), FANOUT + 1);
        for same in &messages[1..FANOUT] {
            assert!(Arc::ptr_eq(same, &messages[0]));
        }
        assert!(Arc::ptr_eq(
            restored.retained.get("queue").unwrap(),
            &messages[0]
        ));
        assert_eq!(messages[FANOUT], other);
        assert!(!Arc::ptr_eq(&messages[FANOUT], &messages[0]));
        assert_eq!(restored.snapshot(), bytes);

        // This image contains references, but its damaged trailer declares
        // there are no referents. A failed install must leave the live state
        // and the context for the next snapshot untouched.
        let mut damaged = bytes.clone();
        damaged.last_chunk_mut::<8>().unwrap().fill(0);
        assert!(restored.restore(&damaged).is_err());
        assert_eq!(restored.snapshot(), bytes);
    }

    #[test]
    fn standalone_persistence_anchors_online_expiry_at_save() {
        let seconds = Duration::from_secs;
        let saved_at = Duration::from_millis(100_250);
        let config = Arc::new(BrokerConfig {
            persistent_client_expiration: Some(seconds(20)),
            ..BrokerConfig::default()
        });
        let snapshot =
            |state: &State, now| rmp_serde::to_vec(&state.persistent_snapshot(now)).unwrap();
        for (interval, clean_start, deadline) in [
            (None, false, Some(saved_at + seconds(20))),
            (Some(u32::MAX), false, Some(seconds(121))),
            (Some(60), false, Some(seconds(121))),
            (Some(5), false, Some(seconds(106))),
            (Some(0), false, None),
            (Some(60), true, None), // Mosquitto's file writer checks Clean Start separately.
        ] {
            let mut state = State::new(config.clone());
            let id: Arc<str> = "client".into();
            let mut connect = claim(id.clone(), clean_start);
            let Command::Claim { request, .. } = &mut connect else {
                unreachable!();
            };
            request.v5 = interval.map(|session_expiry| SessionSettings {
                session_expiry,
                receive_maximum: None,
                will_delay: 0,
                will_expiry: 0,
                will_properties: Vec::new(),
            });
            assert!(matches!(state.apply(connect).reply, Reply::Claimed { .. }));
            let saved = snapshot(&state, saved_at);
            let mut restored = State::new(config.clone());
            let image = rmp_serde::from_slice(&saved).unwrap();
            assert!(restored.restore_persistence(image, seconds(101)));
            let Some(deadline) = deadline else {
                assert!(!restored.sessions.contains_key(&id));
                continue;
            };
            assert_eq!(restored.sessions[&id].expires, Some(deadline));
            let saved_again = snapshot(&restored, seconds(102));
            // Whether the first restart saved or not, neither restart grants
            // another full interval or extends the deadline by the downtime.
            for image in [&saved, &saved_again] {
                let mut restarted = State::new(config.clone());
                let image = rmp_serde::from_slice(image).unwrap();
                assert!(restarted.restore_persistence(image, deadline));
                assert!(!restarted.sessions.contains_key(&id));
            }
        }
    }

    #[test]
    fn session_snapshot_restores_optional_will_and_bridge() {
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        for (id, optional_state) in [("plain", false), ("bridge", true)] {
            let id: Arc<str> = id.into();
            let will = optional_state.then(|| LastWill {
                topic: "device/status".into(),
                payload: Bytes::from_static(b"offline"),
                qos: QoS::AtLeastOnce,
                retain: true,
            });
            let bridge = optional_state.then(|| BridgeState {
                name: "upstream".into(),
                remote_clientid: "remote".into(),
                reuse_remote_clientid: false,
                reuse_local_clientid: false,
                local_clean: false,
                lazy: true,
                online: true,
            });
            let mut connect = make_claim(Owner::LOCAL, [0; 16], id.clone(), false, will.clone());
            let Command::Claim { request, .. } = &mut connect else {
                unreachable!();
            };
            request.bridge = bridge.is_some();
            request.internal_bridge = bridge.clone().map(Box::new);
            request.username_verified = optional_state;
            assert!(matches!(state.apply(connect).reply, Reply::Claimed { .. }));

            let session = &state.sessions[&id];
            let current = rmp_serde::to_vec(session).unwrap();
            assert_eq!(
                &rmp_serde::from_slice::<Session>(&current).unwrap(),
                session
            );
        }
    }

    #[test]
    fn shared_group_keeps_snapshot_order_through_rotation_and_churn() {
        const FILTER: &str = "$share/work/topic";
        let config = Arc::new(BrokerConfig::default());
        let mut state = State::new(config.clone());
        let subscribe = |state: &mut State, lease: &Lease, identifier| {
            let mut request = SubscriptionRequest::legacy((FILTER.into(), QoS::AtMostOnce));
            request.identifier = identifier;
            assert_eq!(
                state
                    .apply(Command::Act(
                        lease.clone(),
                        Operation::Subscribe(vec![request], Duration::ZERO),
                    ))
                    .reply,
                Reply::Subscribed(vec![SubscribeReturnCode::Success(QoS::AtMostOnce)]),
            );
        };
        let clients = [("z-offline", false), ("b-denied", true), ("a-live", true)];
        let leases = clients.map(|(id, transient)| {
            let mut command = claim(id.into(), transient);
            if id == "b-denied" {
                let Command::Claim { request, .. } = &mut command else {
                    unreachable!();
                };
                request.publisher.username = Some("denied".into());
            }
            let Reply::Claimed { lease, .. } = state.apply(command).reply else {
                panic!("claim failed");
            };
            subscribe(&mut state, &lease, 0);
            lease
        });
        let [offline, denied, live] = &leases;
        state.apply(Command::Act(
            offline.clone(),
            Operation::Disconnect {
                graceful: true,
                now: Duration::ZERO,
                expiry: None,
            },
        ));
        assert_eq!(
            state
                .apply(Command::SetAcl {
                    security: 1,
                    text: Some(Bytes::from_static(
                        b"topic read topic\nuser denied\ntopic deny topic\n",
                    )),
                    initial: true,
                })
                .reply,
            Reply::NoChange
        );

        let source = state.sessions[&live.id].publisher.clone();
        let publish = |state: &mut State| {
            let mut effects = Vec::new();
            assert!(state.publish(
                Arc::new(Message {
                    publication_id: Default::default(),
                    source: source.clone(),
                    topic: "topic".into(),
                    payload: Bytes::from_static(b"payload"),
                    qos: QoS::AtMostOnce,
                    retain: false,
                    properties: Vec::new(),
                    expires: None,
                    broker_expires: Some(crate::inbox::MAX_MESSAGE_AGE),
                }),
                Duration::ZERO,
                &mut effects,
            ));
            effects
        };
        assert!(publish(&mut state).is_empty()); // offline, no fallback
        assert!(publish(&mut state).is_empty()); // denied, no fallback
        subscribe(&mut state, live, 7); // replacing the new head must not move it

        let key = SharedKey {
            name: "work".into(),
            filter: "topic".into(),
        };
        let group = &state.groups[&key];
        let bytes = rmp_serde::to_vec(group).unwrap();
        let decoded: SharedGroup = rmp_serde::from_slice(&bytes).unwrap();
        assert!(
            decoded
                .members
                .keys()
                .eq([&live.id, &offline.id, &denied.id])
        );
        assert_eq!(decoded.members[&live.id].subscription.identifier, 7);

        let mut restored = State::new(config);
        restored.restore(&state.snapshot()).unwrap();
        assert!(matches!(
            publish(&mut restored).as_slice(),
            [Effect::Deliver { owner, packet }]
                if *owner == live.epoch && packet.subscription_identifier == 7
        ));
        let unsubscribe = |state: &mut State, lease: &Lease| {
            assert_eq!(
                state
                    .apply(Command::Act(
                        lease.clone(),
                        Operation::Unsubscribe(vec![FILTER.into()]),
                    ))
                    .reply,
                Reply::Unsubscribed(Vec::new()),
            );
        };
        unsubscribe(&mut restored, denied);
        subscribe(&mut restored, denied, 0);
        assert!(
            restored.groups[&key]
                .members
                .keys()
                .eq([&offline.id, &live.id, &denied.id])
        );

        restored.remove_session(&offline.id);
        unsubscribe(&mut restored, live);
        unsubscribe(&mut restored, denied);
        assert!(restored.groups.is_empty());
        restored
            .shared
            .for_each_match("topic", |_, _| panic!("empty group still indexed"))
            .unwrap();
    }

    #[test]
    fn shared_group_import_preserves_member_order_on_replacement() {
        use crate::persistence::{PersistentSession, PersistentState, PersistentSubscription};

        let subscription = |order, identifier| PersistentSubscription {
            filter: "$share/work/topic".into(),
            order,
            qos: QoS::AtLeastOnce,
            no_local: false,
            retain_as_published: false,
            identifier,
        };
        let session = |id: &str, subscriptions| PersistentSession {
            publisher: Publisher {
                id: id.into(),
                username: None,
                security: 1,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            last_mid: 0,
            expiry_interval: None,
            expires: None,
            bridge: None,
            subscriptions,
            outgoing: Vec::new(),
            incoming: Vec::new(),
        };
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let image = PersistentState {
            sessions: vec![
                session("a", vec![subscription(2, 2)]),
                session("z", vec![subscription(1, 1), subscription(3, 3)]),
            ],
            ..PersistentState::default()
        };
        assert!(state.restore_persistence(image, Duration::ZERO));
        let group = state.groups.values().next().unwrap();
        assert!(
            group
                .members
                .iter()
                .map(|(id, sub)| (id.as_ref(), sub.subscription.identifier))
                .eq([("z", 3), ("a", 2)])
        );
    }

    #[test]
    fn standalone_persistence_keeps_offline_and_bridge_expiry_on_reload() {
        let seconds = Duration::from_secs;
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        for (id, cap) in [
            ("offline-unlimited", None),
            ("offline-capped", Some(seconds(50))),
        ] {
            state.apply(Command::ReloadLimits(ReloadableLimits {
                persistent_client_expiration: cap,
                ..state.config().reloadable_limits()
            }));
            let Reply::Claimed { lease, .. } = state.apply(claim(id.into(), false)).reply else {
                panic!("claim failed");
            };
            state.apply(Command::Act(
                lease,
                Operation::Disconnect {
                    now: seconds(70),
                    graceful: true,
                    expiry: None,
                },
            ));
        }
        for (id, local_clean) in [("bridge", false), ("clean-bridge", true)] {
            let mut connect = claim(id.into(), false);
            let Command::Claim { request, .. } = &mut connect else {
                unreachable!();
            };
            request.bridge = true;
            request.internal_bridge = Some(Box::new(BridgeState {
                name: id.into(),
                remote_clientid: id.into(),
                reuse_remote_clientid: false,
                reuse_local_clientid: false,
                local_clean,
                lazy: false,
                online: true,
            }));
            assert!(matches!(state.apply(connect).reply, Reply::Claimed { .. }));
        }
        state.apply(Command::ReloadLimits(ReloadableLimits {
            persistent_client_expiration: Some(seconds(5)),
            ..state.config().reloadable_limits()
        }));
        let image = state.persistent_snapshot(seconds(100));
        let bytes = rmp_serde::to_vec(&image).unwrap();
        let mut restored = State::new(state.config().clone());
        assert!(restored.restore_persistence(rmp_serde::from_slice(&bytes).unwrap(), seconds(110)));
        assert_eq!(
            restored.sessions["offline-capped"].expires,
            Some(seconds(120))
        );
        assert_eq!(restored.sessions["offline-unlimited"].expires, None);
        let bridge = &restored.sessions["bridge"];
        assert_eq!(bridge.expires, None);
        assert!(!bridge.internal_bridge.as_ref().unwrap().online);
        assert!(!restored.sessions.contains_key("clean-bridge"));
        restored.remove_unconfigured_bridges(&BTreeSet::from(["bridge"]));
        assert!(restored.sessions.contains_key("bridge"));
        restored.remove_unconfigured_bridges(&BTreeSet::new());
        assert!(!restored.sessions.contains_key("bridge"));
        assert!(restored.bridges.is_empty());
        assert!(restored.sessions.contains_key("offline-unlimited"));

        // A Mosquitto record with no timestamp still starts a clock on import.
        let mut mosquitto = image;
        mosquitto.sessions.retain(|entry| entry.bridge.is_none());
        mosquitto.from_mosquitto = true;
        let mut imported = State::new(state.config().clone());
        assert!(imported.restore_persistence(mosquitto, seconds(110)));
        assert_eq!(
            imported.sessions["offline-unlimited"].expires,
            Some(seconds(116))
        );
        assert_eq!(
            imported.sessions["offline-capped"].expires,
            Some(seconds(120))
        );
    }

    #[test]
    fn storage_pressure_sheds_new_durable_state_until_cleared() {
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let offline = Arc::<str>::from("offline");
        let live = Arc::<str>::from("live");
        for (id, transient) in [(&offline, false), (&live, true)] {
            let Reply::Claimed { lease, .. } = state.apply(claim(id.clone(), transient)).reply
            else {
                panic!("claim failed");
            };
            state.apply(Command::Act(
                lease.clone(),
                Operation::Subscribe(
                    vec![SubscriptionRequest::legacy((
                        "topic".into(),
                        QoS::AtLeastOnce,
                    ))],
                    Duration::ZERO,
                ),
            ));
            if !transient {
                state.apply(Command::Act(
                    lease,
                    Operation::Disconnect {
                        now: Duration::ZERO,
                        graceful: true,
                        expiry: None,
                    },
                ));
            }
        }
        let source = state.sessions[&live].publisher.clone();
        let publish = |state: &mut State, payload: &'static [u8]| {
            let mut effects = Vec::new();
            state.publish(
                Arc::new(Message {
                    publication_id: Default::default(),
                    source: source.clone(),
                    topic: "topic".into(),
                    payload: Bytes::from_static(payload),
                    qos: QoS::AtLeastOnce,
                    retain: true,
                    properties: Vec::new(),
                    expires: None,
                    broker_expires: Some(crate::inbox::MAX_MESSAGE_AGE),
                }),
                Duration::ZERO,
                &mut effects,
            );
            effects
        };
        let queued = |state: &State| {
            state.sessions[&offline]
                .inbox
                .as_ref()
                .unwrap()
                .outgoing_count()
        };
        publish(&mut state, b"kept");
        assert_eq!(queued(&state), 1);
        state.apply(Command::StoragePressure {
            node: 1,
            active: true,
        });
        let mut restored = State::new(Arc::new(BrokerConfig::default()));
        restored.restore(&state.snapshot()).unwrap();
        assert_eq!(restored.storage_pressure, BTreeSet::from([1]));

        let effects = publish(&mut state, b"live only");
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Deliver { packet, .. } if packet.message.payload == b"live only"[..]
        )));
        assert!(effects.contains(&Effect::QueueFull(offline.clone())));
        assert_eq!(state.sys_counters.get(Metric::Dropped), 1);
        assert_eq!(queued(&state), 1);
        state
            .retained
            .for_each(|message| assert_eq!(message.payload, b"kept"[..]));
        assert_eq!(state.retained.count(), 1);
        publish(&mut state, b"");
        assert_eq!(state.retained.count(), 0);

        let new = Arc::<str>::from("new");
        assert_eq!(
            state.apply(claim(new.clone(), false)).reply,
            Reply::StoragePressure
        );
        let mut v5_claim = claim(new.clone(), true);
        let Command::Claim { request, .. } = &mut v5_claim else {
            unreachable!()
        };
        request.v5 = Some(SessionSettings {
            session_expiry: 60,
            receive_maximum: None,
            will_delay: 0,
            will_expiry: 0,
            will_properties: Vec::new(),
        });
        assert_eq!(state.apply(v5_claim).reply, Reply::StoragePressure);
        assert!(matches!(
            state.apply(claim(Arc::from("clean"), true)).reply,
            Reply::Claimed { present: false, .. }
        ));
        let Reply::Claimed {
            lease,
            present: true,
        } = state.apply(claim(offline.clone(), false)).reply
        else {
            panic!("existing session must resume");
        };
        state.apply(Command::Act(
            lease,
            Operation::Disconnect {
                now: Duration::ZERO,
                graceful: true,
                expiry: None,
            },
        ));

        state.apply(Command::StoragePressure {
            node: 1,
            active: false,
        });
        publish(&mut state, b"stored again");
        assert_eq!(queued(&state), 2);
        assert_eq!(state.retained.count(), 1);
        assert!(matches!(
            state.apply(claim(new, false)).reply,
            Reply::Claimed { .. }
        ));
    }

    #[test]
    fn outbound_prefix_is_lease_fenced_and_replays_after_restore() {
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let owner = |node| Owner {
            node,
            incarnation: [0; 16],
        };
        for node in [1, 2] {
            state.apply(Command::Boot {
                owner: owner(node),
                previous: None,
                now: Duration::ZERO,
            });
        }
        let id = Arc::<str>::from("subscriber");
        let claim = |state: &mut State, node, present| {
            let Reply::Claimed {
                lease,
                present: actual,
            } = state
                .apply(make_claim(owner(node), [0; 16], id.clone(), false, None))
                .reply
            else {
                panic!("claim failed");
            };
            assert_eq!(actual, present);
            lease
        };
        let reserve = |state: &State, lease: &Lease, batch| {
            state
                .outbound_reservation(lease, batch, || Duration::ZERO)
                .unwrap()
        };
        let initial = claim(&mut state, 1, false);
        state.apply(Command::Act(
            initial.clone(),
            Operation::Subscribe(
                vec![SubscriptionRequest::legacy((
                    "queue".into(),
                    QoS::AtLeastOnce,
                ))],
                Duration::ZERO,
            ),
        ));
        state.apply(Command::Act(
            initial,
            Operation::Disconnect {
                now: Duration::ZERO,
                graceful: true,
                expiry: None,
            },
        ));
        let packet = Arc::new(Message {
            publication_id: Default::default(),
            source: state.sessions[&id].publisher.clone(),
            topic: "queue".into(),
            payload: Bytes::from_static(b"offline"),
            qos: QoS::AtLeastOnce,
            retain: false,
            properties: Vec::new(),
            expires: None,
            broker_expires: Some(crate::inbox::MAX_MESSAGE_AGE),
        });
        for _ in 0..2 {
            state.publish(packet.clone(), Duration::ZERO, &mut Vec::new());
        }

        let old = claim(&mut state, 1, true);
        assert!(matches!(
            reserve(&state, &old, false),
            Operation::ReserveOutbound(_)
        ));
        let stale = reserve(&state, &old, true);
        assert!(matches!(stale, Operation::ReserveOutboundPrefix(_)));
        let new = claim(&mut state, 2, true);
        let outcome = state.apply(Command::Act(old, stale));
        assert_eq!(outcome.reply, Reply::Stale);
        assert!(outcome.effects.is_empty());

        let reserve_batch = |state: &State, lease: &Lease| {
            Command::EagerBatch(vec![BatchEntry::Act(Mutations {
                lease: lease.clone(),
                operations: vec![reserve(state, lease, true)],
            })])
        };
        let mut restored = State::new(Arc::new(BrokerConfig::default()));
        restored.restore(&state.snapshot()).unwrap();
        let bytes = rmp_serde::to_vec(&reserve_batch(&state, &new)).unwrap();
        let apply = |state: &mut State| state.apply(rmp_serde::from_slice(&bytes).unwrap());
        let outcome = apply(&mut state);
        assert_eq!(apply(&mut restored), outcome);
        assert_eq!(
            outcome.reply,
            Reply::Batched(vec![vec![Reply::OutboundReserved]])
        );
        assert_eq!(restored.snapshot(), state.snapshot());

        let assert_reserved = |outcome: Outcome, lease: &Lease, expected_dup| {
            assert_eq!(outcome.effects.len(), 2);
            for (index, effect) in outcome.effects.into_iter().enumerate() {
                assert!(matches!(
                    effect,
                    Effect::ReservedOutbound {
                        owner,
                        packet: Outbound::Publish { id: Some(mid), dup, .. },
                    } if owner == lease.epoch && usize::from(mid.get()) == index + 1 && dup == expected_dup
                ));
            }
        };
        assert_reserved(outcome, &new, false);
        restored.restore(&state.snapshot()).unwrap();
        let resumed = claim(&mut restored, 1, true);
        let outcome = restored.apply(reserve_batch(&restored, &resumed));
        assert_reserved(outcome, &resumed, true);
    }

    fn retained_test_message(topic: &str, expires: Option<Duration>) -> Message {
        Message {
            publication_id: Default::default(),
            source: Publisher {
                id: "publisher".into(),
                username: None,
                security: 1,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            topic: topic.into(),
            payload: Bytes::from_static(b"retained"),
            qos: QoS::AtLeastOnce,
            retain: true,
            properties: Vec::new(),
            expires,
            broker_expires: None,
        }
    }

    #[test]
    fn retained_hard_deadline_includes_active_publishers_and_system_topics_with_mqtt_expiry() {
        use crate::inbox::MAX_MESSAGE_AGE;

        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let publisher: Arc<str> = "publisher".into();
        assert!(matches!(
            state.apply(claim(publisher.clone(), false)).reply,
            Reply::Claimed { .. }
        ));
        let published_at = Duration::from_secs(7);
        let deadline = published_at + MAX_MESSAGE_AGE;
        let topics = ["ordinary", "$SYS/test"];
        for topic in topics {
            state.publish(
                retained_test_message(topic, topic.starts_with('$').then_some(deadline))
                    .published(published_at),
                published_at,
                &mut Vec::new(),
            );
        }

        assert_eq!(
            state.next_expiry(),
            Some(published_at + Duration::from_secs(3600))
        );
        let before = deadline - Duration::from_secs(1);
        state.apply(Command::Expire(before));
        let next_sweep = state.next_expiry().unwrap();
        assert!(next_sweep > deadline);
        for topic in topics {
            let visible = |now| {
                !state
                    .retained
                    .inspect(topic, now, false, None, |_| false, |_| false)
            };
            assert!(visible(before));
            assert!(!visible(deadline));
        }
        assert_eq!(state.retained.count(), 2);
        assert!(
            state
                .retained
                .visit("ordinary", deadline, false, None, |_| {
                    panic!("the hard deadline must prevent retained replay even before a sweep")
                })
        );
        assert_eq!(state.retained.count(), 1);
        state.apply(Command::Expire(next_sweep));
        assert_eq!(state.retained.count(), 0);
        assert!(state.sessions[&publisher].owner.is_some());
    }

    #[test]
    fn unchanged_system_retained_values_are_renewed_before_sweep_or_replay() {
        use crate::inbox::MAX_MESSAGE_AGE;

        let start = Duration::from_secs(10);
        let later = start + MAX_MESSAGE_AGE + Duration::from_secs(60);
        let version = "$SYS/broker/version";
        let gauge = "$SYS/broker/clients/active";
        let bridge = "$SYS/broker/connection/bridge/state";
        let orphan = "$SYS/broker/connection/orphan/state";
        for sweep in [false, true] {
            let mut state = State::new(Arc::new(BrokerConfig::default()));
            for topic in [version, gauge] {
                state.publish_system(
                    topic,
                    Bytes::from_static(b"unchanged"),
                    start,
                    None,
                    &mut Vec::new(),
                );
            }
            assert!(matches!(
                state.apply(claim("publisher".into(), false)).reply,
                Reply::Claimed { .. }
            ));
            state.publish(
                retained_test_message(bridge, None).published(start),
                start,
                &mut Vec::new(),
            );
            let Reply::Claimed { lease, .. } = state.apply(claim("orphan".into(), true)).reply
            else {
                panic!("orphan did not connect");
            };
            let mut message = retained_test_message(orphan, None);
            message.source.id = lease.id.clone();
            state.publish(message.published(start), start, &mut Vec::new());
            state.apply(Command::Act(
                lease,
                Operation::Disconnect {
                    now: start,
                    graceful: true,
                    expiry: None,
                },
            ));
            assert!(!state.sessions.contains_key("orphan"));
            let old_copy = state.retained.get(bridge).unwrap().clone();

            if sweep {
                let changes = state.persistence_changes;
                assert!(state.apply(Command::Expire(later)).effects.is_empty());
                assert_eq!(state.persistence_changes, changes);
            }
            let Reply::Claimed { lease, .. } = state.apply(claim("reader".into(), true)).reply
            else {
                panic!("reader did not connect");
            };
            let effects = state
                .apply(Command::Act(
                    lease.clone(),
                    Operation::Subscribe(
                        vec![SubscriptionRequest::legacy((
                            "$SYS/#".into(),
                            QoS::AtMostOnce,
                        ))],
                        later,
                    ),
                ))
                .effects;
            let topics: Vec<_> = effects
                .iter()
                .filter_map(|effect| match effect {
                    Effect::Deliver { owner, packet } if *owner == lease.epoch => {
                        assert!(!packet.message.expired(later));
                        assert!(packet.retain);
                        Some(packet.message.topic.as_ref())
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(topics, [version, gauge, bridge]);
            assert!(old_copy.expired(later));
            assert!(state.retained.get(orphan).is_none());
            assert_eq!(state.retained.count(), 3);
        }
    }

    #[test]
    fn retained_max_age_uses_publish_time_without_shortening_ordinary_deliveries() {
        let hours = |n: u64| Duration::from_secs(n * 3600);
        let config = Arc::new(BrokerConfig {
            retain_max_age: Some(hours(2)),
            ..BrokerConfig::default()
        });
        let mut state = State::new(config.clone());
        let Reply::Claimed { lease, .. } = state.apply(claim("subscriber".into(), false)).reply
        else {
            panic!("subscriber must be claimed");
        };
        state.apply(Command::Act(
            lease.clone(),
            Operation::Subscribe(
                vec![SubscriptionRequest::legacy((
                    "delayed".into(),
                    QoS::AtLeastOnce,
                ))],
                hours(0),
            ),
        ));

        let publish = |state: &mut State, topic, published_at, stored_at, expires| {
            state.publish(
                retained_test_message(topic, expires).published(published_at),
                stored_at,
                &mut Vec::new(),
            );
        };
        publish(&mut state, "refreshed", hours(0), hours(0), None);
        publish(&mut state, "refreshed", hours(1), hours(1), None);
        // As with QoS 2 release, retention can happen later than the ingress.
        publish(&mut state, "delayed", hours(0), hours(1), Some(hours(4)));
        publish(&mut state, "mqtt-ttl", hours(1), hours(1), Some(hours(2)));
        for topic in ["delayed", "mqtt-ttl"] {
            let visible = |now| {
                !state.retained.inspect(
                    topic,
                    now,
                    false,
                    config.retain_max_age,
                    |_| false,
                    |_| false,
                )
            };
            assert!(visible(hours(2) - Duration::from_secs(1)));
            assert!(!visible(hours(2)));
        }

        let image = state.persistent_snapshot(hours(1));
        let mut restored = State::new(config);
        assert!(restored.restore_persistence(image, hours(1)));
        for state in [&mut state, &mut restored] {
            state.apply(Command::Expire(hours(2)));
            let mut topics = Vec::new();
            state
                .retained
                .for_each(|message| topics.push(message.topic.clone()));
            assert_eq!(topics, [Box::<str>::from("refreshed")]);
            state.apply(Command::Expire(hours(3)));
            assert_eq!(state.retained.count(), 0);
        }
        assert!(matches!(
            state
                .apply(Command::Act(lease, Operation::NextOutbound(hours(3))))
                .reply,
            Reply::Outbound(Some(Outbound::Publish { .. }))
        ));
    }

    #[test]
    fn replay_preserves_epochs_qos2_retention_and_inbox_state() {
        let acl = Bytes::from_static(b"topic readwrite topic/#\n");
        let config = Arc::new(BrokerConfig {
            persistent_client_expiration: Some(Duration::from_secs(20)),
            ..BrokerConfig::default()
        });
        let mut left = State::new(config.clone());
        let mut right = State::new(config);
        let subscriber = Lease {
            id: Arc::from("subscriber"),
            epoch: 1,
        };
        let publisher = Lease {
            id: Arc::from("publisher"),
            epoch: 2,
        };
        let new_owner = Lease {
            id: subscriber.id.clone(),
            epoch: 3,
        };
        let qos2 = Publish {
            dup: false,
            qos: QoS::ExactlyOnce,
            retain: true,
            topic: "topic".into(),
            packet_id: PacketId::new(26),
            payload: Bytes::from_static(b"payload"),
        };
        let commands = [
            claim(subscriber.id.clone(), false),
            Command::Act(
                subscriber.clone(),
                Operation::Subscribe(
                    vec![SubscriptionRequest::legacy((
                        "topic/#".into(),
                        QoS::AtLeastOnce,
                    ))],
                    Duration::ZERO,
                ),
            ),
            Command::Act(
                subscriber.clone(),
                Operation::Disconnect {
                    graceful: true,
                    now: Duration::from_secs(1),
                    expiry: None,
                },
            ),
            claim(publisher.id.clone(), false),
            Command::SetAcl {
                security: 1,
                text: Some(acl),
                initial: true,
            },
            Command::Act(
                publisher.clone(),
                Operation::Receive(Publication::legacy(qos2, Duration::ZERO)),
            ),
            Command::Act(
                publisher,
                Operation::Release(PacketId::new(26).unwrap(), Duration::ZERO),
            ),
            Command::AdvanceClock {
                previous: None,
                now: Duration::from_secs(5),
            },
            claim(subscriber.id.clone(), false),
            Command::Act(subscriber, Operation::Unsubscribe(vec!["topic/#".into()])),
            Command::Act(new_owner.clone(), Operation::NextOutbound(Duration::ZERO)),
            Command::Act(
                new_owner.clone(),
                Operation::Ack(PacketId::new(1).unwrap(), Ack::Acknowledged),
            ),
            Command::Act(
                new_owner,
                Operation::Disconnect {
                    graceful: true,
                    now: Duration::from_secs(10),
                    expiry: None,
                },
            ),
            Command::AdvanceClock {
                previous: Some(Duration::from_secs(5)),
                now: Duration::from_secs(40),
            },
        ];
        for (index, command) in commands.into_iter().enumerate() {
            let outcome = left.apply(command.clone());
            let bytes = rmp_serde::to_vec(&command).unwrap();
            assert_eq!(outcome, right.apply(rmp_serde::from_slice(&bytes).unwrap()));
            if index == 9 {
                assert_eq!(outcome.reply, Reply::Stale);
            }
            if index == 10 {
                assert!(
                    matches!(outcome.reply, Reply::Outbound(Some(Outbound::Publish { id: Some(id), dup: false, .. })) if id.get() == 1)
                );
            }
        }
        assert_eq!(left.snapshot(), right.snapshot());
        assert_eq!(left.sessions.len(), 1);
    }

    // lib/handle_pubrec.c: a PUBREC for a queued id must leave it unsent.
    #[test]
    fn replayed_pubrec_leaves_a_queued_message_unsent_until_promotion() {
        let config = Arc::new(BrokerConfig {
            max_inflight_messages: 1,
            ..BrokerConfig::default()
        });
        let subscriber = Lease {
            id: Arc::from("subscriber"),
            epoch: 1,
        };
        let first = PacketId::new(1).unwrap();
        let queued = PacketId::new(2).unwrap();
        let message = Arc::new(Message {
            publication_id: Default::default(),
            source: Publisher {
                id: Arc::from("publisher"),
                username: None,
                security: 1,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            topic: "topic".into(),
            payload: Bytes::from_static(b"payload"),
            qos: QoS::ExactlyOnce,
            retain: false,
            properties: Vec::new(),
            expires: None,
            broker_expires: Some(crate::inbox::MAX_MESSAGE_AGE),
        });
        let act = |operation| Command::Act(subscriber.clone(), operation);
        let mut state = State::new(config);
        for command in [
            claim(subscriber.id.clone(), false),
            act(Operation::Subscribe(
                vec![SubscriptionRequest::legacy((
                    "topic".into(),
                    QoS::ExactlyOnce,
                ))],
                Duration::ZERO,
            )),
            act(Operation::Forward(message.clone(), Duration::ZERO)),
            act(Operation::Forward(message, Duration::ZERO)),
            act(Operation::NextOutbound(Duration::ZERO)),
        ] {
            state.apply(command);
        }
        for command in [
            act(Operation::Ack(queued, Ack::Received)),
            act(Operation::Ack(first, Ack::Received)),
            act(Operation::Ack(first, Ack::Completed)),
        ] {
            let bytes = rmp_serde::to_vec(&command).unwrap();
            let command = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(state.apply(command).reply, Reply::NoChange);
        }
        let next = state.apply(act(Operation::NextOutbound(Duration::ZERO)));
        assert!(
            matches!(
                next.reply,
                Reply::Outbound(Some(Outbound::Publish { id: Some(id), dup: false, .. }))
                    if id == queued
            ),
            "{:?}",
            next.reply
        );
    }

    #[test]
    fn node_loss_uses_committed_time_and_a_late_boot_cannot_fence_the_successor() {
        let mut state = State::new(Arc::new(BrokerConfig {
            persistent_client_expiration: Some(Duration::from_secs(10)),
            ..BrokerConfig::default()
        }));
        let first = Owner {
            node: 1,
            incarnation: [1; 16],
        };
        let successor = Owner {
            node: 1,
            incarnation: [2; 16],
        };
        let original_boot = Command::Boot {
            owner: first,
            previous: None,
            now: Duration::ZERO,
        };
        state.apply(original_boot.clone());
        let id: Arc<str> = Arc::from("offline");
        state.apply(make_claim(first, [3; 16], id.clone(), false, None));
        let time = Duration::from_secs(50);
        state.node_event(5, 1, true, Some(time));
        assert_eq!(state.next_expiry(), Some(Duration::from_secs(60)));
        state.apply(Command::Boot {
            owner: successor,
            previous: Some(first.incarnation),
            now: Duration::from_secs(51),
        });
        let Reply::Claimed { lease, .. } = state
            .apply(make_claim(
                successor,
                [4; 16],
                Arc::from("new"),
                false,
                None,
            ))
            .reply
        else {
            panic!("successor must be able to claim sessions");
        };
        assert_eq!(state.apply(original_boot).reply, Reply::Stale);
        assert!(state.owns(successor, &lease));
        state.apply(Command::Expire(Duration::from_secs(59)));
        assert!(state.sessions.contains_key(&id));
        state.apply(Command::Expire(Duration::from_secs(60)));
        assert!(!state.sessions.contains_key(&id));
    }

    #[test]
    fn incremental_checkpoint_preserves_a_same_size_acl_replacement() {
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let set = |text| Command::SetAcl {
            security: 1,
            text: Some(Bytes::from_static(text)),
            initial: false,
        };
        state.apply(set(b"topic read zone/a\n"));
        let (previous, base) = state.metadata(None).unwrap();
        state.apply(Command::Expire(Duration::from_secs(1)));
        let (previous, idle) = state.metadata(Some(previous)).unwrap();
        assert!(idle.security.is_none() && idle.iot.is_none());
        let replacement = b"topic read zone/b\n";
        state.apply(set(replacement));
        let (_, delta) = state.metadata(Some(previous)).unwrap();
        let mut loaded = State::default();
        loaded
            .load_metadata(
                3,
                rows::Metadata {
                    runtime: delta.runtime,
                    security: delta.security.or(base.security).unwrap(),
                    telemetry: delta.telemetry,
                    iot: delta.iot.or(base.iot).unwrap(),
                },
            )
            .unwrap();
        assert_eq!(
            loaded.acl_text(1).unwrap().as_deref(),
            Some(replacement.as_slice())
        );
    }

    #[test]
    fn committed_limits_survive_replay_and_snapshot_restore() {
        let config = Arc::new(BrokerConfig {
            clientid_prefixes: Some("startup-".into()),
            max_packet_size: 1024,
            ..BrokerConfig::default()
        });
        let mut state = State::new(config.clone());
        let owner = Owner {
            node: 1,
            incarnation: [1; 16],
        };
        state.apply(Command::Boot {
            owner,
            previous: None,
            now: Duration::ZERO,
        });
        let Reply::Claimed { lease, .. } = state
            .apply(make_claim(owner, [2; 16], Arc::from("source"), false, None))
            .reply
        else {
            panic!("publisher must be claimed");
        };
        let packet = Publish {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: "a".into(),
            packet_id: None,
            payload: Bytes::from_static(b"ab"),
        };
        let old_snapshot = state.snapshot();

        let limits = ReloadableLimits {
            message_size_limit: 1,
            persistent_client_expiration: Some(Duration::from_secs(3)),
            queue_qos0_messages: true,
            upgrade_outgoing_qos: true,
            allow_duplicate_messages: false,
            clientid_prefixes: None,
            retain_max_age: Some(Duration::from_secs(60)),
        };
        let encoded = rmp_serde::to_vec(&Command::ReloadLimits(limits.clone())).unwrap();
        state.apply(rmp_serde::from_slice(&encoded).unwrap());
        let mut restored = State::new(config);
        restored.restore(&state.snapshot()).unwrap();
        for replica in [&mut state, &mut restored] {
            assert_eq!(replica.config().reloadable_limits(), limits);
            assert_eq!(replica.config().max_packet_size, 1024);
            assert_eq!(
                replica
                    .apply(Command::Act(
                        lease.clone(),
                        Operation::Receive(Publication {
                            packet: packet.clone(),
                            properties: Vec::new(),
                            expires: None,
                            now: Duration::ZERO,
                        }),
                    ))
                    .reply,
                Reply::PublishReason(R::PACKET_TOO_LARGE.0)
            );
        }

        restored.restore(&old_snapshot).unwrap();
        assert_eq!(restored.config().message_size_limit, 0);
        assert_eq!(
            restored.config().clientid_prefixes.as_deref(),
            Some("startup-")
        );
    }

    proptest! {
        #[test]
        fn randomized_serialized_replay_matches_snapshot_restore(
            operations in prop::collection::vec((any::<u8>(), any::<u8>(), any::<u8>()), 20..120),
            cut in any::<usize>()
        ) {
            let config = Arc::new(BrokerConfig {
                max_inflight_messages: 2,
                max_queued_messages: 4,
                persistent_client_expiration: Some(Duration::from_secs(10)),
                retain_expiry_interval: Some(Duration::from_secs(8)),
                ..BrokerConfig::default()
            });
            let mut a = State::new(config.clone());
            let mut b = State::new(config.clone());
            let mut restored = State::new(config);
            let cut = cut % operations.len();
            let owners = [Owner { node: 1, incarnation: [1;16] }, Owner { node: 2, incarnation: [2;16] }];
            let clients: Vec<Arc<str>> = ["c", "a", "b", "x"].into_iter().map(Arc::from).collect();
            for owner in owners {
                let boot = Command::Boot { owner, previous: None, now: Duration::ZERO };
                a.apply(boot.clone());
                b.apply(boot.clone());
                restored.apply(boot);
            }
            for (index, (client, op, value)) in operations.into_iter().enumerate() {
                let now = Duration::from_secs(index as u64);
                let id = &clients[usize::from(client) % clients.len()];
                let owner = owners[usize::from(value) % owners.len()];
                let epoch = a.sessions.get(id).map_or(0, |session| session.epoch);
                let lease = Lease { id: id.clone(), epoch };
                let qos = [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce][usize::from(value) % 3];
                let filter = ["a/#", "#", "$share/work/#", "$share/other/#"][usize::from(value) % 4];
                let topic = ["a", "a/b", "c"][usize::from(value) % 3];
                let mid = PacketId::new(u16::from(value % 4) + 1).unwrap();
                let command = match op % 12 {
                    0 | 1 => {
                        let mut claim = make_claim(owner, [index as u8;16], id.clone(), value % 3 == 0, Some(LastWill {
                            topic: "a/will".into(), payload: Bytes::from_static(b"gone"), qos, retain: value % 2 == 0,
                        }));
                        let Command::Claim { request, .. } = &mut claim else { unreachable!() };
                        request.now = now;
                        if op % 12 == 1 {
                            request.v5 = Some(SessionSettings {
                                session_expiry: u32::from(value % 6),
                                receive_maximum: Some(u16::from(value % 5) + 1),
                                will_delay: u32::from(value % 10),
                                will_expiry: u32::from(value % 5),
                                will_properties: vec![PublishProperty::ContentType("a/type".into())],
                            });
                        }
                        claim
                    }
                    2 => Command::Act(lease, Operation::Subscribe(vec![SubscriptionRequest {
                        no_local: !filter.starts_with("$share/") && value % 3 == 0,
                        retain_as_published: value % 3 == 1,
                        retain_handling: value % 3,
                        identifier: u32::from(value % 8),
                        ..SubscriptionRequest::legacy((filter.into(), qos))
                    }], now)),
                    3 => Command::Act(lease, Operation::Unsubscribe(vec![filter.into()])),
                    4 => Command::Act(lease, Operation::Receive(Publication {
                        packet: Publish {
                            dup: value % 2 == 0, qos, retain: value % 5 == 0, topic: topic.into(),
                            packet_id: (qos != QoS::AtMostOnce).then_some(mid), payload: Bytes::from(vec![value; usize::from(value % 4)]),
                        },
                        properties: vec![PublishProperty::User("key".into(), "value".into())],
                        expires: Message::expiry(now, u32::from(value % 4)),
                        now,
                    })),
                    5 => Command::Act(lease, Operation::Release(mid, now)),
                    6 if value % 2 == 0 => Command::Act(lease, Operation::ReserveOutbound(now)),
                    6 => Command::Act(lease, Operation::NextOutbound(now)),
                    7 => Command::Act(lease, Operation::Ack(mid, Ack::Acknowledged)),
                    8 => Command::Act(lease, Operation::Disconnect { graceful: value % 2 == 0, now, expiry: None }),
                    9 => Command::AdvanceClock { previous: a.clock, now },
                    10 => Command::SetAcl {
                        security: 1, initial: false,
                        text: Some(Bytes::from_static(if value % 2 == 0 { b"topic readwrite #\n" } else { b"topic readwrite a/#\n" })),
                    },
                    _ => Command::ReloadLimits(ReloadableLimits {
                        message_size_limit: usize::from(value % 3),
                        persistent_client_expiration: (value % 2 == 0).then(|| Duration::from_secs(u64::from(value % 12))),
                        queue_qos0_messages: value & 1 != 0,
                        upgrade_outgoing_qos: value & 2 != 0,
                        allow_duplicate_messages: value & 4 != 0,
                        clientid_prefixes: (value & 8 != 0).then(|| topic.to_owned()),
                        retain_max_age: (value & 16 != 0).then(|| Duration::from_secs(u64::from(value % 12) + 1)),
                    }),
                };
                let command = match command {
                    Command::Act(lease, operation) if value % 2 == 0 && matches!(op % 12, 4 | 5 | 7) => {
                        Command::EagerBatch(vec![BatchEntry::Act(Mutations { lease, operations: vec![operation] })])
                    }
                    command => command,
                };
                let encoded = rmp_serde::to_vec(&command).unwrap();
                let load = || rmp_serde::from_slice(&encoded).unwrap();
                let outcome = a.apply(load());
                prop_assert_eq!(&outcome, &b.apply(load()));
                prop_assert_eq!(&outcome, &restored.apply(load()));
                a.applied = index as u64;
                b.applied = index as u64;
                restored.applied = index as u64;
                if index == cut {
                    restored.restore(&a.snapshot()).unwrap();
                    prop_assert_eq!(a.config().reloadable_limits(), restored.config().reloadable_limits());
                }
            }
            let final_bytes = a.snapshot();
            prop_assert_eq!(&final_bytes, &b.snapshot());
            prop_assert_eq!(&final_bytes, &restored.snapshot());
        }
    }
}
