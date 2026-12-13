pub(crate) mod rows;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque, hash_map::Entry},
    hash::{BuildHasherDefault, DefaultHasher},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use mqx_codec::v5::Property;
use mqx_codec::{PacketId, QoS};
use serde::{Deserialize, Serialize};

use crate::{
    BrokerConfig,
    persistence::{PersistentOutgoing, PersistentSession},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Publisher {
    pub(crate) id: Arc<str>,
    pub(crate) username: Option<Arc<str>>,
    pub(crate) security: u64,
    pub(crate) dynamic_security: Option<bool>,
    pub(crate) external: Option<(u32, mqx_auth::external::Binding)>,
    pub(crate) device_target: Option<Arc<str>>,
}

pub(crate) const MAX_MESSAGE_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Message {
    // SQL identity distinguishes independent equal publications from fan-out.
    // It is local to the database, not part of the MQTT or standalone format.
    #[serde(skip)]
    pub(crate) publication_id: rows::PublicationId,
    pub(crate) source: Publisher,
    pub(crate) topic: Box<str>,
    pub(crate) payload: Bytes,
    pub(crate) qos: QoS,
    pub(crate) retain: bool,
    pub(crate) properties: Vec<PublishProperty>,
    pub(crate) expires: Option<Duration>,
    /// Absolute broker deadline, independent of whether the publisher sent an MQTT 5 property.
    pub(crate) broker_expires: Option<Duration>,
}

impl Message {
    pub(crate) fn identify(&self, last: &mut u64) {
        self.publication_id.value.get_or_init(|| {
            *last += 1;
            *last
        });
    }

    pub(crate) const CERTIFICATE_PREFIX: &str = "$sparkplug/certificates/";

    pub(crate) fn cap_age(&mut self, published_at: Duration) {
        self.publication_id.invalidate();
        let cap = published_at.saturating_add(MAX_MESSAGE_AGE);
        let cap = self
            .broker_expires
            .map_or(cap, |previous| previous.min(cap));
        self.broker_expires = Some(cap);
        if let Some(expiry) = &mut self.expires {
            *expiry = (*expiry).min(cap);
        }
    }

    pub(crate) fn published(mut self, now: Duration) -> Arc<Self> {
        self.cap_age(now);
        Arc::new(self)
    }

    pub(crate) fn sparkplug_certificate(&self, retain: bool) -> Arc<Self> {
        let mut topic = String::with_capacity(Self::CERTIFICATE_PREFIX.len() + self.topic.len());
        topic.push_str(Self::CERTIFICATE_PREFIX);
        topic.push_str(&self.topic);
        Arc::new(Self {
            publication_id: Default::default(),
            source: Publisher {
                id: Arc::default(),
                username: None,
                security: 0,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            topic: topic.into_boxed_str(),
            payload: self.payload.clone(),
            qos: self.qos,
            retain,
            properties: self.properties.clone(),
            // The retained BIRTH copy must not outlive a shorter source expiry.
            expires: self.expires,
            broker_expires: self.broker_expires,
        })
    }

    // database.c: db__message_store reserves zero and UINT32_MAX for no expiry.
    pub(crate) fn expiry(now: Duration, interval: u32) -> Option<Duration> {
        (interval != 0 && interval != u32::MAX)
            .then(|| now.saturating_add(Duration::from_secs(u64::from(interval))))
    }

    pub(crate) fn broker_expired(&self, now: Duration) -> bool {
        self.broker_expires.is_some_and(|at| now >= at)
    }

    pub(crate) fn expired(&self, now: Duration) -> bool {
        Self::expired_at(self.expires, self.broker_expires, now)
    }

    pub(crate) fn expired_at(
        expires: Option<Duration>,
        broker_expires: Option<Duration>,
        now: Duration,
    ) -> bool {
        broker_expires.is_some_and(|at| now >= at)
            || expires.is_some_and(|expiry| now.as_secs() > expiry.as_secs())
    }
}

// The subset of v5 properties persisted by property_broker.c:
// property__process_publish and property__process_will. Order is significant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum PublishProperty {
    PayloadFormat(u8),
    ContentType(String),
    ResponseTopic(String),
    CorrelationData(Bytes),
    User(String, String),
}

impl PublishProperty {
    pub(crate) fn take(property: Property) -> Option<Self> {
        Some(match property {
            Property::PayloadFormatIndicator(value) => Self::PayloadFormat(value),
            Property::ContentType(value) => Self::ContentType(value),
            Property::ResponseTopic(value) => Self::ResponseTopic(value),
            Property::CorrelationData(value) => Self::CorrelationData(value),
            Property::UserProperty(name, value) => Self::User(name, value),
            _ => return None,
        })
    }

    pub(crate) fn wire(&self) -> Property {
        match self {
            Self::PayloadFormat(value) => Property::PayloadFormatIndicator(*value),
            Self::ContentType(value) => Property::ContentType(value.clone()),
            Self::ResponseTopic(value) => Property::ResponseTopic(value.clone()),
            Self::CorrelationData(value) => Property::CorrelationData(value.clone()),
            Self::User(name, value) => Property::UserProperty(name.clone(), value.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Delivery {
    #[cfg_attr(test, serde(with = "crate::snapshot"))]
    pub(crate) message: Arc<Message>,
    pub(crate) qos: QoS,
    pub(crate) retain: bool,
    pub(crate) dedup_id: Option<DedupId>,
    pub(crate) subscription_identifier: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum DedupId {
    Log(u64),
    Peer([u64; 2]),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Outbound {
    Publish {
        delivery: Delivery,
        id: Option<PacketId>,
        dup: bool,
    },
    Release(PacketId),
    Expired(Option<PacketId>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Ack {
    Received,
    Acknowledged,
    Completed,
    Rejected,
    Dropped,
    Expired,
    PublishRefused,
}

impl Ack {
    // database.c: db__message_delete_outgoing counts normal acknowledgements
    // and the negative PUBREC path, but not discards for an oversized packet.
    pub(crate) fn counts_for_persistence(self) -> bool {
        matches!(
            self,
            Self::Acknowledged
                | Self::PublishRefused
                | Self::Completed
                | Self::Rejected
                | Self::Expired
        )
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Publish,
    AwaitAck,
    AwaitRec,
    Release,
    AwaitComp,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Outgoing {
    // An expired packet that was already sent still owns its MID and credit.
    delivery: Option<Delivery>,
    id: Option<PacketId>,
    dup: bool,
    phase: Phase,
}

impl Outgoing {
    fn qos(&self) -> QoS {
        self.delivery.as_ref().map_or_else(
            || {
                if self.phase == Phase::AwaitAck {
                    QoS::AtLeastOnce
                } else {
                    QoS::ExactlyOnce
                }
            },
            |delivery| delivery.qos,
        )
    }

    fn is_release(&self) -> bool {
        matches!(self.phase, Phase::Release | Phase::AwaitComp)
    }
}

// Match the legacy socket's write coalescing budget; the in-flight window
// itself can be larger or unlimited.
const REPLAY_BATCH_PACKETS: usize = 16;
const REPLAY_BATCH_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OutboundPrefix {
    next_unsent: usize,
    ids: Vec<PacketId>,
    now: Duration,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Counters {
    count: usize,
    bytes: usize,
    qos_count: usize,
    qos_bytes: usize,
}

impl Counters {
    fn add(&mut self, qos: QoS, bytes: usize) {
        self.count += 1;
        self.bytes += bytes;
        if qos != QoS::AtMostOnce {
            self.qos_count += 1;
            self.qos_bytes += bytes;
        }
    }

    fn change(&mut self, entry: &Outgoing, add: bool) {
        let bytes = entry
            .delivery
            .as_ref()
            .map_or(0, |delivery| delivery.message.payload.len());
        if add {
            self.add(entry.qos(), bytes);
        } else {
            self.count -= 1;
            self.bytes -= bytes;
            if entry.qos() != QoS::AtMostOnce {
                self.qos_count -= 1;
                self.qos_bytes -= bytes;
            }
        }
    }
}

// Logical deque positions let front removals advance an origin without
// reindexing the remaining messages. For a middle removal only the same
// shorter side that VecDeque shifts needs updating. Never iterate the map.
#[derive(Debug, Default, PartialEq, Eq)]
struct QueuePositions {
    ids: HashMap<PacketId, usize, BuildHasherDefault<DefaultHasher>>,
    origin: usize,
    duplicates: bool,
}

impl QueuePositions {
    fn rebuild(&mut self, queue: &VecDeque<Outgoing>) {
        self.ids.clear();
        self.origin = 0;
        self.duplicates = false;
        for (index, entry) in queue.iter().enumerate() {
            self.insert(index, entry.id);
        }
        self.trim();
    }

    fn insert(&mut self, index: usize, id: Option<PacketId>) {
        if let Some(id) = id {
            match self.ids.entry(id) {
                Entry::Vacant(slot) => {
                    slot.insert(self.origin.wrapping_add(index));
                }
                // Imported databases can contain duplicate MIDs; preserve
                // the first-match behavior of their original deque.
                Entry::Occupied(_) => self.duplicates = true,
            }
        }
    }

    fn get(&self, queue: &VecDeque<Outgoing>, id: PacketId) -> Option<usize> {
        let index = self.ids.get(&id)?.wrapping_sub(self.origin);
        let matches = queue.get(index).is_some_and(|entry| entry.id == Some(id));
        debug_assert!(matches, "indexed MID must match its deque position");
        matches.then_some(index)
    }

    fn removed(&mut self, queue: &VecDeque<Outgoing>, index: usize, id: Option<PacketId>) {
        debug_assert!(
            index <= queue.len(),
            "removed position must be in the old deque"
        );
        if self.duplicates || index > queue.len() {
            self.rebuild(queue);
            return;
        }
        if let Some(id) = id {
            let removed = self.ids.remove(&id);
            debug_assert!(removed.is_some(), "removed MID must have a deque position");
        }
        let moved = if index < queue.len() - index {
            self.origin = self.origin.wrapping_add(1);
            0..index
        } else {
            index..queue.len()
        };
        for (index, entry) in queue.iter().enumerate().skip(moved.start).take(moved.len()) {
            if let Some(id) = entry.id {
                let Some(position) = self.ids.get_mut(&id) else {
                    debug_assert!(false, "shifted MID must have a deque position");
                    self.rebuild(queue);
                    return;
                };
                *position = self.origin.wrapping_add(index);
            }
        }
        self.trim();
    }

    fn trim(&mut self) {
        if self.ids.capacity() > 32 && self.ids.len() < self.ids.capacity() / 4 {
            self.ids.shrink_to(self.ids.len().max(8));
        }
    }
}

// Consecutive occupied packet IDs are one run, so wrapping past a stalled
// inbox doesn't probe every MID while holding the broker state lock.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MidRuns {
    ranges: BTreeMap<u16, u16>,
    // Mosquitto's database can contain repeated outgoing IDs after wrap.
    // Count only the extra holders so dropping one doesn't free the ID.
    extra_holders: BTreeMap<PacketId, usize>,
}

impl MidRuns {
    fn before(&self, id: u16) -> Option<(u16, u16)> {
        self.ranges
            .range(..=id)
            .next_back()
            .map(|(&start, &end)| (start, end))
    }

    fn next_free(&self, id: u16) -> Option<u16> {
        match self.before(id) {
            Some((_, end)) if end >= id => end.checked_add(1),
            _ => Some(id),
        }
    }

    fn insert(&mut self, id: PacketId) {
        let mid = id.get();
        let before = self.before(mid);
        if before.is_some_and(|(_, end)| end >= mid) {
            let extra = self.extra_holders.entry(id).or_default();
            debug_assert!(*extra < usize::MAX, "MID holder count must fit");
            *extra = extra.saturating_add(1);
            return;
        }
        let end = mid
            .checked_add(1)
            .and_then(|next| self.ranges.remove(&next))
            .unwrap_or(mid);
        if let Some((start, _)) = before.filter(|&(_, prev)| prev.checked_add(1) == Some(mid)) {
            let Some(previous_end) = self.ranges.get_mut(&start) else {
                debug_assert!(false, "adjacent MID range must exist");
                return;
            };
            *previous_end = end;
        } else {
            self.ranges.insert(mid, end);
        }
    }

    fn remove(&mut self, id: PacketId) {
        if let Some(extra) = self.extra_holders.get_mut(&id) {
            debug_assert!(*extra > 0, "extra MID holder count must be nonzero");
            *extra = extra.saturating_sub(1);
            if *extra == 0 {
                self.extra_holders.remove(&id);
            }
            return;
        }
        let mid = id.get();
        let Some((start, end)) = self.before(mid).filter(|&(_, end)| mid <= end) else {
            debug_assert!(false, "removed MID must belong to an occupied range");
            return;
        };
        if start == mid {
            self.ranges.remove(&start);
        } else {
            let Some(previous_end) = self.ranges.get_mut(&start) else {
                debug_assert!(false, "occupied MID range must exist");
                return;
            };
            *previous_end = mid - 1;
        }
        if mid < end {
            self.ranges.insert(mid + 1, end);
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Inbox {
    last_mid: u16,
    last_delivered: Option<DedupId>,
    in_flight: VecDeque<Outgoing>,
    queued: VecDeque<Outgoing>,
    flight_stats: Counters,
    queue_stats: Counters,
    next_unsent: usize,
    dropped: bool,
    incoming: BTreeMap<PacketId, Incoming>,
    incoming_bytes: usize,
    incoming_slots: usize,
    pub(crate) receive_maximum: Option<u16>,
    send_used: usize,
    pub(crate) bridge_receive_maximum: Option<u16>,
    payloadless: usize,
    expiry: Option<Duration>,
    bridge_mids: BTreeSet<PacketId>,
    #[serde(skip)]
    parked: Option<Box<rows::Parked>>,
    #[serde(skip)]
    occupied_mids: MidRuns,
    #[serde(skip)]
    flight_positions: QueuePositions,
    #[serde(skip)]
    queue_positions: QueuePositions,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Incoming {
    #[cfg_attr(test, serde(with = "crate::snapshot::optional"))]
    message: Option<Arc<Message>>,
    repeated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Offer {
    Ready,
    Queued,
    Dropped,
    FirstDrop,
    Suppressed,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct OfflineQueue {
    pub(crate) queue_qos0: bool,
    pub(crate) clean: bool,
    pub(crate) pressure: bool,
}

pub(crate) enum Receive {
    Accepted,
    Quota,
    Duplicate,
}

pub(crate) fn queue_message_expiry(message: &Message) -> Duration {
    let at = message
        .broker_expires
        .expect("queued message has a broker deadline");
    message
        .expires
        .and_then(|mqtt| mqtt.as_secs().checked_add(1))
        .map_or(at, |mqtt| at.min(Duration::from_secs(mqtt)))
}

pub(crate) fn queue_expiry_tick(at: Duration) -> Duration {
    // Coalesce busy queues to at most one replicated sweep per hour.
    const HOUR: u64 = 3600;
    let elapsed = Duration::new(at.as_secs() % HOUR, at.subsec_nanos());
    if elapsed.is_zero() {
        at
    } else {
        at.saturating_add(Duration::from_secs(HOUR) - elapsed)
    }
}

fn schedule_queue_expiry(expiry: &mut Option<Duration>, message: &Message) {
    let at = queue_expiry_tick(queue_message_expiry(message));
    *expiry = Some(expiry.map_or(at, |previous| previous.min(at)));
}

impl Inbox {
    pub(crate) fn persist_into(
        &self,
        entry: &mut PersistentSession,
        now: Duration,
        mut intern: impl FnMut(&Arc<Message>) -> usize,
    ) {
        entry.last_mid = self.last_mid;
        entry
            .incoming
            .extend(self.incoming.iter().map(|(&id, entry)| {
                let message = entry
                    .message
                    .as_ref()
                    .filter(|message| !message.expired(now));
                (id, message.map(&mut intern))
            }));
        entry.outgoing.extend(
            self.in_flight
                .iter()
                .map(|entry| (entry, false))
                .chain(self.queued.iter().map(|entry| (entry, true)))
                .filter_map(|(entry, queued)| {
                    let delivery = entry.delivery.as_ref().filter(|d| {
                        d.message.source.id.as_ref() != crate::iot::DIRECT_SOURCE
                            && !d.message.expired(now)
                    });
                    let release = entry.is_release();
                    if delivery.is_none() && !release {
                        return None;
                    }
                    Some(PersistentOutgoing {
                        message: delivery.map(|delivery| intern(&delivery.message)),
                        id: entry.id,
                        qos: entry.qos(),
                        retain: delivery.is_some_and(|delivery| delivery.retain),
                        dup: entry.dup,
                        release,
                        queued,
                        identifier: delivery.map_or(0, |delivery| delivery.subscription_identifier),
                    })
                }),
        );
    }

    pub(crate) fn restore_persisted(
        entry: &mut PersistentSession,
        messages: &[Arc<Message>],
        config: &BrokerConfig,
        now: Duration,
    ) -> Self {
        let mut inbox = Self {
            last_mid: entry.last_mid,
            ..Self::default()
        };
        for (id, index) in std::mem::take(&mut entry.incoming) {
            if let std::collections::btree_map::Entry::Vacant(slot) = inbox.incoming.entry(id) {
                let message = index
                    .map(|index| &messages[index])
                    .filter(|message| !message.expired(now))
                    .cloned();
                if let Some(message) = &message {
                    inbox.incoming_bytes += message.payload.len();
                } else {
                    inbox.payloadless += 1;
                }
                slot.insert(Incoming {
                    message,
                    repeated: false,
                });
            }
        }
        inbox.incoming_slots = inbox.incoming.len().min(config.max_inflight_messages);
        for msg in std::mem::take(&mut entry.outgoing) {
            let delivery = msg
                .message
                .map(|index| &messages[index])
                .filter(|message| !message.expired(now))
                .map(|message| Delivery {
                    message: message.clone(),
                    qos: msg.qos,
                    retain: msg.retain,
                    dedup_id: None,
                    subscription_identifier: msg.identifier,
                });
            if delivery.is_none() {
                if !msg.release {
                    continue;
                }
                inbox.payloadless += 1;
            }
            let outgoing = Outgoing {
                delivery,
                id: msg.id,
                dup: msg.dup,
                phase: if msg.release {
                    Phase::Release
                } else {
                    Phase::Publish
                },
            };
            // persist_read.c: persist__client_msg_restore respects the new
            // server's flight quota even for records that were in flight.
            if msg.queued
                || (msg.qos != QoS::AtMostOnce
                    && !below(inbox.flight_stats.qos_count, config.max_inflight_messages))
            {
                inbox.queue_stats.change(&outgoing, true);
                inbox.queued.push_back(outgoing);
            } else {
                inbox.push_flight(outgoing);
            }
        }
        inbox.restore_mids();
        inbox.rebuild_expiry();
        inbox
    }

    pub(crate) fn visit_messages(&self, mut visit: impl FnMut(&Arc<Message>)) {
        for entry in self.in_flight.iter().chain(&self.queued) {
            if let Some(delivery) = &entry.delivery {
                visit(&delivery.message);
            }
        }
        for message in self
            .incoming
            .values()
            .filter_map(|entry| entry.message.as_ref())
        {
            visit(message);
        }
    }

    pub(crate) fn restore_mids(&mut self) {
        if self.parked.is_some() {
            return;
        }
        self.occupied_mids = MidRuns::default();
        for id in self
            .in_flight
            .iter()
            .chain(&self.queued)
            .filter_map(|entry| entry.id)
            .chain(self.bridge_mids.iter().copied())
        {
            self.occupied_mids.insert(id);
        }
        self.flight_positions.rebuild(&self.in_flight);
        self.queue_positions.rebuild(&self.queued);
    }

    fn rebuild_expiry(&mut self) {
        let mut expiry = None;
        self.visit_messages(|message| schedule_queue_expiry(&mut expiry, message));
        self.expiry = expiry;
    }

    pub(crate) fn next_expiry(&self) -> Option<Duration> {
        (self.parked.as_ref().is_some_and(|p| p.has_payload)
            || self.in_flight.len() + self.queued.len() + self.incoming.len() > self.payloadless)
            .then_some(self.expiry)
            .flatten()
    }

    pub(crate) fn expire(&mut self, now: Duration) -> u64 {
        debug_assert!(self.parked.is_none());
        let mut expired = 0;
        let mut expiry = None;
        let mut index = 0;
        let next_unsent = self.next_unsent;
        let flight_len = self.in_flight.len();
        self.in_flight.retain_mut(|entry| {
            let reserved = index < next_unsent;
            index += 1;
            let Some(delivery) = entry.delivery.as_ref() else {
                return true;
            };
            if !delivery.message.expired(now) {
                schedule_queue_expiry(&mut expiry, &delivery.message);
                return true;
            }
            expired += 1;
            self.flight_stats.change(entry, false);
            if entry.phase != Phase::Publish {
                // A started wire exchange still owns its MID and original
                // credit. Expiry frees the payload, not the peer's ACK.
                entry.delivery = None;
                self.payloadless += 1;
                self.flight_stats.change(entry, true);
                return true;
            }
            if reserved {
                self.next_unsent -= 1;
            }
            if entry.qos() != QoS::AtMostOnce {
                self.send_used = self.send_used.saturating_sub(1);
            }
            if let Some(id) = entry.id {
                self.occupied_mids.remove(id);
            }
            false
        });
        let queue_len = self.queued.len();
        self.queued.retain_mut(|entry| {
            let Some(delivery) = entry.delivery.as_ref() else {
                return true;
            };
            if !delivery.message.expired(now) {
                schedule_queue_expiry(&mut expiry, &delivery.message);
                return true;
            }
            expired += 1;
            self.queue_stats.change(entry, false);
            if entry.is_release() {
                entry.delivery = None;
                self.payloadless += 1;
                self.queue_stats.change(entry, true);
                true
            } else {
                if let Some(id) = entry.id {
                    self.occupied_mids.remove(id);
                }
                false
            }
        });
        if self.in_flight.len() != flight_len {
            self.flight_positions.rebuild(&self.in_flight);
        }
        if self.queued.len() != queue_len {
            self.queue_positions.rebuild(&self.queued);
        }
        trim_queue(&mut self.in_flight);
        trim_queue(&mut self.queued);
        for entry in self.incoming.values_mut() {
            let Some(message) = &entry.message else {
                continue;
            };
            if message.expired(now) {
                expired += 1;
                self.incoming_bytes -= message.payload.len();
                self.payloadless += 1;
                entry.message = None;
            } else {
                schedule_queue_expiry(&mut expiry, message);
            }
        }
        self.expiry = expiry;
        expired
    }

    pub(crate) fn visit_acl_topics(&self, now: Duration, mut visit: impl FnMut(&str, bool)) {
        for message in self
            .in_flight
            .iter()
            .chain(&self.queued)
            .filter_map(|entry| Some(&entry.delivery.as_ref()?.message))
        {
            if !message.expired(now) {
                visit(&message.topic, false);
            }
        }
        for message in self
            .incoming
            .values()
            .filter_map(|entry| entry.message.as_ref())
        {
            if !message.expired(now) {
                visit(&message.topic, true);
            }
        }
    }

    // lib/util_mosq.c: mosquitto__mid_generate; subs.c: subs__send allocates
    // before duplicate suppression and queue admission, so even drops use IDs.
    pub(crate) fn offer(
        &mut self,
        delivery: Delivery,
        online: bool,
        max_qos: QoS,
        config: &BrokerConfig,
    ) -> Offer {
        self.offer_with_offline(delivery, online, max_qos, config, OfflineQueue::default())
    }

    fn allocate_mid(&mut self) -> Option<PacketId> {
        // util_mosq.c: mosquitto__mid_generate wraps to one. A stalled
        // outgoing exchange or queued message must keep its ID across wraps.
        let first = self.last_mid.wrapping_add(1).max(1);
        let id = self
            .occupied_mids
            .next_free(first)
            .or_else(|| self.occupied_mids.next_free(1))?;
        self.last_mid = id;
        PacketId::new(id)
    }

    pub(crate) fn reserve_bridge_mid(&mut self) -> Option<PacketId> {
        let id = self.allocate_mid()?;
        self.bridge_mids.insert(id);
        self.occupied_mids.insert(id);
        Some(id)
    }

    pub(crate) fn release_bridge_mid(&mut self, id: PacketId) {
        if self.bridge_mids.remove(&id) {
            self.occupied_mids.remove(id);
        }
    }

    pub(crate) fn reset_bridge_mids(&mut self) {
        for &id in &self.bridge_mids {
            self.occupied_mids.remove(id);
        }
        self.bridge_mids.clear();
    }

    pub(crate) fn outgoing_count(&self) -> usize {
        self.in_flight.len() + self.queued.len()
    }

    // A second window is already waiting behind the unacknowledged one.
    // Cap the watermark so a large receive maximum doesn't hide congestion.
    pub(crate) fn backlogged(&self) -> bool {
        self.queued.len() >= self.in_flight.len().clamp(1, 32)
    }

    pub(crate) fn offer_with_offline(
        &mut self,
        mut delivery: Delivery,
        online: bool,
        max_qos: QoS,
        config: &BrokerConfig,
        queue: OfflineQueue,
    ) -> Offer {
        let id = if delivery.qos == QoS::AtMostOnce {
            None
        } else {
            self.allocate_mid()
        };
        if delivery.dedup_id.is_some() && delivery.dedup_id == self.last_delivered {
            return Offer::Suppressed;
        }
        // database.c: db__message_insert_outgoing checks QoS 0 admission per insertion.
        if !online
            && (queue.clean
                || delivery.qos == QoS::AtMostOnce
                    && !(config.queue_qos0_messages || queue.queue_qos0))
        {
            return Offer::Suppressed;
        }
        let ready = online && self.flight_available(delivery.qos, config);
        let exhausted =
            delivery.qos != QoS::AtMostOnce && max_qos != QoS::AtMostOnce && id.is_none();
        if exhausted
            || !ready
                && ((online && delivery.qos == QoS::AtMostOnce)
                    || (!online && queue.pressure)
                    || !self.queue_available(online, &self.queue_stats, config))
        {
            return if std::mem::replace(&mut self.dropped, true) {
                Offer::Dropped
            } else {
                Offer::FirstDrop
            };
        }
        if delivery.dedup_id.is_some() {
            self.last_delivered = delivery.dedup_id;
        }
        // database.c: db__message_insert_outgoing clamps delivery QoS after
        // admitting the message, e.g. after a session changes listeners.
        if delivery.qos as u8 > max_qos as u8 {
            delivery.qos = max_qos;
        }
        if self.next_expiry().is_none() {
            self.expiry = None;
        }
        schedule_queue_expiry(&mut self.expiry, &delivery.message);
        if let Some(id) = id {
            self.occupied_mids.insert(id);
        }
        let entry = Outgoing {
            delivery: Some(delivery),
            id,
            dup: false,
            phase: Phase::Publish,
        };
        if ready {
            self.push_flight(entry);
            Offer::Ready
        } else {
            self.queue_stats.change(&entry, true);
            self.queue_positions.insert(self.queued.len(), entry.id);
            self.queued.push_back(entry);
            Offer::Queued
        }
    }

    fn send_maximum(&self, config: &BrokerConfig) -> usize {
        self.receive_maximum
            .map_or(config.max_inflight_messages, usize::from)
    }

    // database.c: db__ready_for_flight checks existing payload bytes, so the
    // last admitted packet can cross the configured byte limit.
    fn flight_available(&self, qos: QoS, config: &BrokerConfig) -> bool {
        self.flight_fits(qos, &self.flight_stats, self.send_used, config)
    }

    fn flight_fits(
        &self,
        qos: QoS,
        flight: &Counters,
        send_used: usize,
        config: &BrokerConfig,
    ) -> bool {
        if qos == QoS::AtMostOnce {
            return below(flight.count - self.next_unsent, config.max_queued_messages)
                && below(
                    flight.bytes.saturating_sub(config.max_inflight_bytes),
                    config.max_queued_bytes,
                );
        }
        let used = if self.receive_maximum.is_some() {
            send_used
        } else {
            flight.qos_count
        };
        below(used, self.send_maximum(config)) && below(flight.qos_bytes, config.max_inflight_bytes)
    }

    // A retained replay is append-only until the SUBSCRIBE finishes. Use
    // the real admission checks on counters, never a copy of the packets.
    pub(crate) fn replay_admission(
        &self,
        max_qos: QoS,
        config: &BrokerConfig,
    ) -> impl FnMut(QoS, usize) -> bool {
        let mut flight = self.flight_stats;
        let mut queued = self.queue_stats;
        let mut used = self.send_used;
        // Only the number of free MIDs matters here, not allocation order.
        let mut next = Some(1);
        move |qos, bytes| {
            let ready = self.flight_fits(qos, &flight, used, config);
            if !ready && (qos == QoS::AtMostOnce || !self.queue_available(true, &queued, config)) {
                return false;
            }
            if qos != QoS::AtMostOnce && max_qos != QoS::AtMostOnce {
                let Some(mid) = next.and_then(|n| self.occupied_mids.next_free(n)) else {
                    return false;
                };
                next = mid.checked_add(1);
            }
            let qos = if qos as u8 > max_qos as u8 {
                max_qos
            } else {
                qos
            };
            if ready {
                flight.add(qos, bytes);
                used += usize::from(qos != QoS::AtMostOnce);
            } else {
                queued.add(qos, bytes);
            }
            true
        }
    }

    fn push_flight(&mut self, entry: Outgoing) {
        if entry.qos() != QoS::AtMostOnce
            && let Some(max) = self.receive_maximum
        {
            self.send_used = (self.send_used + 1).min(usize::from(max));
        }
        self.flight_stats.change(&entry, true);
        self.flight_positions.insert(self.in_flight.len(), entry.id);
        self.in_flight.push_back(entry);
    }

    // database.c: db__ready_for_queue adds one flight window while online.
    // Unlike Mosquitto, count all queued traffic, including offline QoS 0.
    fn queue_available(&self, online: bool, queued: &Counters, config: &BrokerConfig) -> bool {
        let extra_count = if online { self.send_maximum(config) } else { 0 };
        let extra_bytes = if online { config.max_inflight_bytes } else { 0 };
        below(
            (queued.count + self.parked.as_ref().map_or(0, |p| p.queued))
                .saturating_sub(extra_count),
            config.max_queued_messages,
        ) && below(
            (queued.bytes + self.parked.as_ref().map_or(0, |p| p.queued_bytes))
                .saturating_sub(extra_bytes),
            config.max_queued_bytes,
        )
    }

    fn promote(&mut self, config: &BrokerConfig) {
        let old_len = self.queued.len();
        while self
            .queued
            .front()
            .is_some_and(|entry| self.flight_available(entry.qos(), config))
        {
            let entry = self.queued.pop_front().unwrap();
            self.queue_positions.removed(&self.queued, 0, entry.id);
            self.queue_stats.change(&entry, false);
            self.push_flight(entry);
        }
        if self.queued.len() != old_len {
            trim_queue(&mut self.queued);
        }
    }

    pub(crate) fn has_outbound(&self, config: &BrokerConfig) -> bool {
        self.in_flight
            .iter()
            .skip(self.next_unsent)
            .any(|entry| matches!(entry.phase, Phase::Publish | Phase::Release))
            || self
                .queued
                .front()
                .is_some_and(|entry| self.flight_available(entry.qos(), config))
    }

    pub(crate) fn has_reserved(&self) -> bool {
        self.next_unsent != 0
    }

    // Only a live, connection-local inbox can consume QoS 0 without a
    // replicated reservation. Never skip the head or promote a queued packet.
    pub(crate) fn take_ready(
        &mut self,
        now: Duration,
        fits: impl FnOnce(&Delivery) -> bool,
    ) -> Option<Outbound> {
        let entry = self.in_flight.get(self.next_unsent)?;
        let delivery = entry.delivery.as_ref()?;
        if delivery.qos != QoS::AtMostOnce {
            return self.reserve_ready_qos1(now, fits);
        }
        if entry.phase != Phase::Publish || self.expired_before_qos0(now) || !fits(delivery) {
            return None;
        }
        Some(self.take_qos0())
    }

    fn take_qos0(&mut self) -> Outbound {
        let entry = self.remove_flight(self.next_unsent);
        Outbound::Publish {
            delivery: entry.delivery.unwrap(),
            id: None,
            dup: false,
        }
    }

    pub(crate) fn reserve_ready_qos1(
        &mut self,
        now: Duration,
        fits: impl FnOnce(&Delivery) -> bool,
    ) -> Option<Outbound> {
        let entry = self.in_flight.get_mut(self.next_unsent)?;
        let delivery = entry.delivery.as_ref()?;
        if entry.phase != Phase::Publish
            || delivery.qos != QoS::AtLeastOnce
            || delivery.message.expires.is_some()
            || delivery.message.broker_expired(now)
            || !fits(delivery)
        {
            return None;
        }
        self.next_unsent += 1;
        Some(reserve_publish(entry))
    }

    fn replay_prefix_ids(&self, now: Duration) -> impl Iterator<Item = PacketId> + '_ {
        let mut room = REPLAY_BATCH_BYTES;
        self.in_flight
            .iter()
            .skip(self.next_unsent)
            .take(REPLAY_BATCH_PACKETS)
            .map_while(move |entry| {
                let delivery = entry.delivery.as_ref()?;
                let message = &delivery.message;
                if entry.phase != Phase::Publish
                    || delivery.qos != QoS::AtLeastOnce
                    || message.expires.is_some()
                    || message.broker_expired(now)
                    || message.topic.starts_with(crate::control::PREFIX)
                {
                    return None;
                }
                let id = entry.id?;
                // At most five fixed header bytes, two topic-length bytes
                // and two MID bytes. A mount point can only shorten the topic.
                room = room.checked_sub(message.topic.len() + message.payload.len() + 9)?;
                Some(id)
            })
    }

    pub(crate) fn outbound_prefix(&self, now: Duration) -> Option<OutboundPrefix> {
        let mut ready = self.replay_prefix_ids(now);
        let first = ready.next()?;
        let second = ready.next()?;
        let mut ids = Vec::with_capacity(REPLAY_BATCH_PACKETS);
        ids.extend([first, second]);
        ids.extend(ready);
        Some(OutboundPrefix {
            next_unsent: self.next_unsent,
            ids,
            now,
        })
    }

    pub(crate) fn reserve_outbound_prefix(
        &mut self,
        prefix: OutboundPrefix,
        mut emit: impl FnMut(Outbound),
    ) -> bool {
        let count = prefix.ids.len();
        // The owning socket serializes its ACKs, drops and timed reservations
        // with this request. Other publications only append, or reserve a
        // ready packet in apply order, advancing the cursor. The lease fences
        // off a reconnect (which resets the cursor). Check the whole observed
        // prefix before committing any attempt; never skip or promote here.
        if self.next_unsent != prefix.next_unsent
            || !(2..=REPLAY_BATCH_PACKETS).contains(&count)
            || !self
                .replay_prefix_ids(prefix.now)
                .take(count)
                .eq(prefix.ids)
        {
            return false;
        }
        for entry in self.in_flight.iter_mut().skip(self.next_unsent).take(count) {
            emit(reserve_publish(entry));
        }
        self.next_unsent += count;
        true
    }

    // database.c: db__message_write_inflight_out_latest starts at the head
    // when a new QoS 0 follows the only already-written in-flight message.
    // The write's expiry check can then free that message's send quota.
    fn expired_before_qos0(&self, now: Duration) -> bool {
        self.receive_maximum.is_some()
            && self.next_unsent == 1
            && self.in_flight.get(1).is_some_and(|entry| {
                entry.phase == Phase::Publish && entry.qos() == QoS::AtMostOnce
            })
            && self.in_flight[0].delivery.as_ref().is_some_and(|delivery| {
                delivery.message.expired(now) && !delivery.message.broker_expired(now)
            })
    }

    pub(crate) fn expire_before_qos0(&mut self, now: Duration) {
        if self.expired_before_qos0(now) {
            self.send_used = self.send_used.saturating_sub(1);
            self.remove_flight(0);
        }
    }

    pub(crate) fn next_outbound(
        &mut self,
        config: &BrokerConfig,
        now: Duration,
    ) -> Option<Outbound> {
        self.promote(config);
        loop {
            // database.c: db__message_write_inflight_out uses a strict comparison.
            // Equality still permits delivery without a Message Expiry property.
            let entry = self.in_flight.get_mut(self.next_unsent)?;
            if entry.phase == Phase::Publish
                && entry
                    .delivery
                    .as_ref()
                    .is_some_and(|delivery| delivery.message.expired(now))
            {
                if entry.qos() != QoS::AtMostOnce {
                    self.send_used = self.send_used.saturating_sub(1);
                }
                self.remove_flight(self.next_unsent);
                self.promote(config);
                continue;
            }
            match entry.phase {
                Phase::Publish if entry.qos() == QoS::AtMostOnce => return Some(self.take_qos0()),
                Phase::Publish => {
                    let packet = reserve_publish(entry);
                    self.next_unsent += 1;
                    return Some(packet);
                }
                Phase::Release => {
                    entry.phase = Phase::AwaitComp;
                    self.next_unsent += 1;
                    return Some(Outbound::Release(entry.id.unwrap()));
                }
                Phase::AwaitAck | Phase::AwaitRec | Phase::AwaitComp => self.next_unsent += 1,
            }
        }
    }

    pub(crate) fn iot_direct_nonce(&self, id: PacketId) -> Option<[u8; 16]> {
        let entry = if self.flight_positions.duplicates {
            self.in_flight
                .iter()
                .find(|entry| entry.id == Some(id) && entry.phase == Phase::AwaitAck)?
        } else {
            let index = self.flight_positions.get(&self.in_flight, id)?;
            let entry = self.in_flight.get(index)?;
            (entry.phase == Phase::AwaitAck).then_some(entry)?
        };
        crate::iot::direct_nonce(&entry.delivery.as_ref()?.message)
    }

    #[cfg(test)]
    pub(crate) fn in_flight(&self, id: PacketId) -> bool {
        self.flight_positions.get(&self.in_flight, id).is_some()
    }

    // Promotions during this batch must not make an input ID eligible for
    // the same batch. Check only the already-written in-flight prefix.
    pub(crate) fn emitted_ack_prefix(
        &self,
        ids: &[PacketId],
        pending_writes: usize,
        mount_len: usize,
    ) -> usize {
        self.in_flight
            .iter()
            .take(self.next_unsent.saturating_sub(pending_writes))
            .zip(ids)
            .take_while(|(entry, id)| {
                entry.phase == Phase::AwaitAck
                    && entry.id == Some(**id)
                    && entry.delivery.as_ref().is_some_and(|delivery| {
                        let topic = &delivery.message.topic;
                        mount_len < topic.len() && topic.is_char_boundary(mount_len)
                    })
            })
            .count()
    }

    // database.c: db__message_delete_outgoing, db__message_update_outgoing;
    // lib/handle_pubrec.c: even an unknown PUBREC gets a PUBREL on v3.x.
    pub(crate) fn ack(&mut self, id: PacketId, kind: Ack, config: &BrokerConfig) -> bool {
        // lib/handle_pubackcomp.c: even unknown ACK/COMP returns send quota.
        // database.c: oversize drops and negative PUBREC remove the message
        // without returning this quota for the current connection.
        if matches!(
            kind,
            Ack::Acknowledged | Ack::PublishRefused | Ack::Completed
        ) {
            self.send_used = self.send_used.saturating_sub(1);
        }
        if let Some(index) = self.flight_positions.get(&self.in_flight, id) {
            let Some(entry) = self.in_flight.get_mut(index) else {
                debug_assert!(false, "indexed flight entry must still exist");
                return true;
            };
            // The local expiration notice can outlive the reservation (for
            // example, across a bridge transport reset). It cannot expire
            // an unattempted packet that happens to have the same MID.
            if kind == Ack::Expired
                && (index >= self.next_unsent
                    || !matches!(entry.phase, Phase::AwaitAck | Phase::AwaitRec))
            {
                return true;
            }
            if !ack_entry(entry, kind) {
                return false;
            }
            if kind == Ack::Expired {
                self.send_used = self.send_used.saturating_sub(1);
            }
            if kind != Ack::Received {
                self.remove_flight(index);
            }
        } else if !matches!(kind, Ack::Expired | Ack::Received)
            && let Some(index) = self.queue_positions.get(&self.queued, id)
        {
            // handle_pubrec.c: handle__pubrec calls db__message_update_outgoing
            // with persist = true, which never looks at queued messages, so a
            // PUBREC naming a queued id only gets its PUBREL.
            let Some(entry) = self.queued.get_mut(index) else {
                debug_assert!(false, "indexed queued entry must still exist");
                return true;
            };
            if !ack_entry(entry, kind) {
                return false;
            }
            let Some(entry) = self.queued.remove(index) else {
                debug_assert!(false, "indexed queued entry must still exist after ACK");
                return true;
            };
            self.queue_positions.removed(&self.queued, index, entry.id);
            self.remove_queued_stats(&entry);
            trim_queue(&mut self.queued);
        }
        if kind != Ack::Received {
            self.promote(config);
        }
        true
    }

    fn remove_flight(&mut self, index: usize) -> Outgoing {
        let entry = self.in_flight.remove(index).unwrap();
        self.flight_positions
            .removed(&self.in_flight, index, entry.id);
        if index < self.next_unsent {
            self.next_unsent -= 1;
        }
        if let Some(id) = entry.id {
            self.occupied_mids.remove(id);
        }
        trim_queue(&mut self.in_flight);
        self.payloadless -= usize::from(entry.delivery.is_none());
        self.flight_stats.change(&entry, false);
        entry
    }

    fn remove_queued_stats(&mut self, entry: &Outgoing) {
        if let Some(id) = entry.id {
            self.occupied_mids.remove(id);
        }
        self.payloadless -= usize::from(entry.delivery.is_none());
        self.queue_stats.change(entry, false);
    }

    pub(crate) fn reset_outbound(&mut self) {
        self.dropped = false;
        self.next_unsent = 0;
        let len = self.in_flight.len();
        self.in_flight.retain(|entry| {
            if entry.delivery.is_none() && !entry.is_release() {
                self.payloadless -= 1;
                self.flight_stats.change(entry, false);
                if let Some(id) = entry.id {
                    self.occupied_mids.remove(id);
                }
                false
            } else {
                true
            }
        });
        if self.in_flight.len() != len {
            self.flight_positions.rebuild(&self.in_flight);
        }
        trim_queue(&mut self.in_flight);
        for entry in &mut self.in_flight {
            entry.phase = if matches!(entry.phase, Phase::AwaitComp | Phase::Release) {
                Phase::Release
            } else {
                Phase::Publish
            };
        }
    }

    // database.c: db__messages_delete uses separate clean flags for the two directions.
    pub(crate) fn bridge_reset(&mut self, clean_outgoing: bool, clean_incoming: bool) {
        self.reset_bridge_mids();
        self.reset_outbound();
        if clean_outgoing {
            self.payloadless -= self
                .in_flight
                .iter()
                .chain(&self.queued)
                .filter(|entry| entry.delivery.is_none())
                .count();
            self.in_flight = VecDeque::new();
            self.queued = VecDeque::new();
            self.occupied_mids = MidRuns::default();
            self.flight_positions = QueuePositions::default();
            self.queue_positions = QueuePositions::default();
            self.flight_stats = Counters::default();
            self.queue_stats = Counters::default();
            self.last_delivered = None;
            self.send_used = 0;
        }
        if clean_incoming {
            self.payloadless -= self
                .incoming
                .values()
                .filter(|entry| entry.message.is_none())
                .count();
            self.incoming.clear();
            self.incoming_bytes = 0;
            self.incoming_slots = 0;
        }
        if self.next_expiry().is_none() {
            self.expiry = None;
        }
    }

    // database.c: db__message_reconnect_reset and db__check_acl_of_all_messages.
    // db__expire_all_messages prunes both directions on reconnection.
    pub(crate) fn resume(
        &mut self,
        mut allowed: impl FnMut(&Message, bool) -> bool,
        config: &BrokerConfig,
        now: Duration,
    ) {
        self.expire(now);
        self.reset_outbound();
        if self.receive_maximum.is_none() {
            self.promote(config);
        }
        let flight_len = self.in_flight.len();
        let queue_len = self.queued.len();
        self.in_flight.retain(|entry| {
            let allowed = entry
                .delivery
                .as_ref()
                .is_none_or(|delivery| allowed(&delivery.message, false));
            if !allowed {
                self.flight_stats.change(entry, false);
                if let Some(id) = entry.id {
                    self.occupied_mids.remove(id);
                }
            }
            allowed
        });
        self.queued.retain(|entry| {
            let allowed = entry
                .delivery
                .as_ref()
                .is_none_or(|delivery| allowed(&delivery.message, false));
            if !allowed {
                self.queue_stats.change(entry, false);
                if let Some(id) = entry.id {
                    self.occupied_mids.remove(id);
                }
            }
            allowed
        });
        if self.in_flight.len() != flight_len {
            self.flight_positions.rebuild(&self.in_flight);
        }
        if self.queued.len() != queue_len {
            self.queue_positions.rebuild(&self.queued);
        }
        trim_queue(&mut self.in_flight);
        trim_queue(&mut self.queued);
        self.incoming_slots = self.incoming.len().min(self.incoming_maximum(config));
        self.incoming.retain(|_, entry| {
            let Some(message) = &entry.message else {
                return true;
            };
            let allowed = allowed(message, true);
            if !allowed {
                self.incoming_bytes -= message.payload.len();
            }
            allowed
        });
        for entry in self.incoming.values_mut() {
            entry.repeated = false;
        }
        if let Some(maximum) = self.receive_maximum {
            self.send_used = self.flight_stats.qos_count.min(usize::from(maximum));
            self.incoming_slots = self.incoming.len().min(self.incoming_maximum(config));
            self.promote(config);
        }
        self.rebuild_expiry();
    }

    // src/handle_connack.c: handle__connack_properties recomputes the send
    // quota from the messages already in flight when a bridge CONNACK changes
    // Receive Maximum. Nothing was written before CONNACK except packets a
    // cluster reserved, so keep the cursor, phases and DUP flags.
    pub(crate) fn bridge_connack(&mut self, config: &BrokerConfig) {
        if let Some(maximum) = self.receive_maximum {
            self.send_used = self.flight_stats.qos_count.min(usize::from(maximum));
        }
        self.promote(config);
    }

    // handle_publish.c: handle__accepted_publish replaces a pending QoS 2 on
    // mismatched content, even if DUP is set, and rejects the second retry.
    // Quota-rejected publishes are acknowledged but not stored.
    pub(crate) fn receive(
        &mut self,
        id: PacketId,
        message: Arc<Message>,
        config: &BrokerConfig,
    ) -> Receive {
        // A payload-free entry still represents a pending QoS 2 exchange.
        // Reusing its MID cannot turn a retransmission into a new message.
        if let Some(previous) = self.incoming.get_mut(&id) {
            if previous.message.as_ref().is_none_or(|previous| {
                previous.qos == message.qos
                    && previous.topic == message.topic
                    && previous.payload == message.payload
            }) {
                return if std::mem::replace(&mut previous.repeated, true) {
                    Receive::Duplicate
                } else {
                    Receive::Accepted
                };
            }
            self.remove_incoming(id);
        }
        if self.incoming_available(config) {
            if self.incoming_maximum(config) != 0 {
                self.incoming_slots += 1;
            }
            self.incoming_bytes += message.payload.len();
            if self.next_expiry().is_none() {
                self.expiry = None;
            }
            schedule_queue_expiry(&mut self.expiry, &message);
            self.incoming.insert(
                id,
                Incoming {
                    message: Some(message),
                    repeated: false,
                },
            );
            Receive::Accepted
        } else {
            Receive::Quota
        }
    }

    pub(crate) fn incoming_bytes_for(&self, id: PacketId) -> Option<usize> {
        self.incoming
            .get(&id)
            .map(|entry| entry.message.as_ref().map_or(0, |m| m.payload.len()))
    }

    // A QoS 1 PUBLISH is immediately acknowledged and has no incoming
    // state of its own. Only pending QoS 2 handshakes can make it change
    // the inbox or its receive quota (handle_publish.c: handle__accepted_publish).
    pub(crate) fn simple_qos1(&self) -> bool {
        self.incoming.is_empty() && self.incoming_slots == 0
    }

    pub(crate) fn can_publish_qos1(&mut self, id: PacketId, config: &BrokerConfig) -> bool {
        self.remove_incoming(id);
        let admitted = self.incoming_available(config);
        if !admitted {
            self.credit_incoming();
        }
        admitted
    }

    fn incoming_available(&self, config: &BrokerConfig) -> bool {
        below(self.incoming_slots, self.incoming_maximum(config))
            && below(self.incoming_bytes, config.max_inflight_bytes)
    }

    fn incoming_maximum(&self, config: &BrokerConfig) -> usize {
        self.bridge_receive_maximum
            .map_or(config.max_inflight_messages, usize::from)
    }

    // lib/send_mosq.c: send__puback and send__pubcomp credit the quota even
    // when the corresponding QoS 1 publish or QoS 2 release was rejected.
    pub(crate) fn credit_incoming(&mut self) {
        self.incoming_slots = self.incoming_slots.saturating_sub(1);
    }

    // lib/handle_pubrel.c: send PUBCOMP even when no message is stored.
    pub(crate) fn release(&mut self, id: PacketId) -> Option<Arc<Message>> {
        self.credit_incoming();
        self.remove_incoming(id)
    }

    fn remove_incoming(&mut self, id: PacketId) -> Option<Arc<Message>> {
        let entry = self.incoming.remove(&id)?;
        if let Some(message) = &entry.message {
            self.incoming_bytes -= message.payload.len();
        } else {
            self.payloadless -= 1;
        }
        entry.message
    }
}

pub(super) fn trim_queue<T>(queue: &mut VecDeque<T>) {
    // Keep a small hot window, not the peak size of a previous backlog.
    // Leave room for growth after a trim so the copy cost stays amortized.
    let capacity = queue.capacity();
    if capacity > 4 && queue.is_empty() {
        *queue = VecDeque::new();
    } else if capacity > 32 && queue.len() <= capacity / 4 {
        queue.shrink_to((queue.len() * 2).max(16));
    }
}

fn below(value: usize, limit: usize) -> bool {
    limit == 0 || value < limit
}

fn reserve_publish(entry: &mut Outgoing) -> Outbound {
    let packet = Outbound::Publish {
        delivery: entry.delivery.as_ref().unwrap().clone(),
        id: entry.id,
        dup: entry.dup,
    };
    // database.c: db__message_write_inflight_out_single marks the attempt
    // before any retry; reconnect preserves DUP.
    entry.dup = true;
    entry.phase = if entry.qos() == QoS::AtLeastOnce {
        Phase::AwaitAck
    } else {
        Phase::AwaitRec
    };
    packet
}

fn ack_entry(entry: &mut Outgoing, kind: Ack) -> bool {
    match kind {
        Ack::Received if entry.qos() == QoS::ExactlyOnce => {
            entry.phase = Phase::AwaitComp;
            true
        }
        Ack::Acknowledged | Ack::PublishRefused => entry.qos() == QoS::AtLeastOnce,
        Ack::Completed => entry.qos() == QoS::ExactlyOnce && entry.phase == Phase::AwaitComp,
        Ack::Rejected => entry.qos() == QoS::ExactlyOnce && entry.phase == Phase::AwaitRec,
        Ack::Dropped => true,
        Ack::Expired => matches!(entry.phase, Phase::AwaitAck | Phase::AwaitRec),
        Ack::Received => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivery(bytes: &'static [u8], qos: QoS) -> Delivery {
        Delivery {
            message: Arc::new(Message {
                publication_id: Default::default(),
                source: Publisher {
                    id: Arc::from("source"),
                    username: None,
                    security: 0,
                    dynamic_security: None,
                    external: None,
                    device_target: None,
                },
                topic: "topic".into(),
                payload: Bytes::from_static(bytes),
                qos,
                retain: false,
                properties: Vec::new(),
                expires: None,
                broker_expires: Some(MAX_MESSAGE_AGE),
            }),
            qos,
            retain: false,
            dedup_id: None,
            subscription_identifier: 0,
        }
    }

    fn assert_publish_id(inbox: &mut Inbox, config: &BrokerConfig, expected: u16) {
        assert!(
            matches!(inbox.next_outbound(config, Duration::ZERO), Some(Outbound::Publish { id: Some(id), dup: false, .. }) if id.get() == expected)
        );
    }

    #[test]
    fn replay_prefix_stops_at_each_noneligible_entry_and_ignores_a_concurrent_append() {
        let config = BrokerConfig::default();
        for kind in 0..5 {
            let mut inbox = Inbox::default();
            let lead = delivery(b"lead", QoS::AtLeastOnce);
            for packet in [lead.clone(), lead] {
                assert_eq!(
                    inbox.offer(packet, true, QoS::ExactlyOnce, &config),
                    Offer::Ready
                );
            }
            let qos = match kind {
                0 => QoS::AtMostOnce,
                1 => QoS::ExactlyOnce,
                _ => QoS::AtLeastOnce,
            };
            assert_eq!(
                inbox.offer(delivery(b"barrier", qos), true, QoS::ExactlyOnce, &config),
                Offer::Ready
            );
            let barrier = &mut inbox.in_flight[2];
            match kind {
                0 => {}
                1 => barrier.phase = Phase::Release,
                2 => {
                    Arc::get_mut(&mut barrier.delivery.as_mut().unwrap().message)
                        .unwrap()
                        .expires = Some(Duration::from_secs(1));
                }
                3 => barrier.id = None,
                _ => {
                    Arc::get_mut(&mut barrier.delivery.as_mut().unwrap().message)
                        .unwrap()
                        .topic = "$CONTROL/test".into();
                }
            }

            let prefix = inbox.outbound_prefix(Duration::ZERO).unwrap();
            assert_eq!(prefix.ids.len(), 2);
            assert_eq!(
                inbox.offer(
                    delivery(b"append", QoS::AtLeastOnce),
                    true,
                    QoS::ExactlyOnce,
                    &config
                ),
                Offer::Ready
            );
            let mut packets = Vec::new();
            assert!(inbox.reserve_outbound_prefix(prefix, |packet| packets.push(packet)));
            assert_eq!(packets.len(), 2);
            for (index, packet) in packets.into_iter().enumerate() {
                assert!(matches!(
                    packet,
                    Outbound::Publish { id: Some(id), dup: false, .. }
                        if usize::from(id.get()) == index + 1
                ));
            }
            assert_eq!(inbox.next_unsent, 2);
            assert!(inbox.outbound_prefix(Duration::ZERO).is_none());
            assert!(!inbox.in_flight[3].dup);
        }
    }

    #[test]
    fn replay_prefix_rejects_ack_or_reservation_races_without_partial_effects() {
        let config = BrokerConfig::default();
        for acknowledged in [false, true] {
            let mut inbox = Inbox::default();
            for _ in 0..4 {
                assert_eq!(
                    inbox.offer(
                        delivery(b"", QoS::AtLeastOnce),
                        true,
                        QoS::ExactlyOnce,
                        &config
                    ),
                    Offer::Ready
                );
            }
            let planned = inbox.outbound_prefix(Duration::ZERO).unwrap();
            if acknowledged {
                assert!(inbox.ack(PacketId::new(2).unwrap(), Ack::Acknowledged, &config));
            } else {
                assert!(inbox.reserve_ready_qos1(Duration::ZERO, |_| true).is_some());
            }
            assert!(!inbox.reserve_outbound_prefix(planned, |_| panic!("stale reservation")));
            assert_publish_id(&mut inbox, &config, if acknowledged { 1 } else { 2 });
        }
    }

    #[test]
    fn replay_prefix_bounds_count_and_bytes() {
        let config = BrokerConfig::default();
        let mut inbox = Inbox::default();
        for _ in 0..=REPLAY_BATCH_PACKETS {
            assert_eq!(
                inbox.offer(
                    delivery(b"", QoS::AtLeastOnce),
                    true,
                    QoS::ExactlyOnce,
                    &config
                ),
                Offer::Ready
            );
        }
        assert_eq!(
            inbox.outbound_prefix(Duration::ZERO).unwrap().ids.len(),
            REPLAY_BATCH_PACKETS
        );

        let mut inbox = Inbox::default();
        for _ in 0..2 {
            assert_eq!(
                inbox.offer(
                    delivery(&[0; REPLAY_BATCH_BYTES / 2], QoS::AtLeastOnce),
                    true,
                    QoS::ExactlyOnce,
                    &config
                ),
                Offer::Ready
            );
        }
        assert!(inbox.outbound_prefix(Duration::ZERO).is_none());
    }

    // util_mosq.c: mosquitto__mid_generate skips zero at wraparound.
    #[test]
    fn qos0_does_not_consume_a_mid_and_wrap_skips_zero() {
        let config = BrokerConfig::default();
        let mut inbox = Inbox {
            last_mid: u16::MAX - 1,
            ..Inbox::default()
        };
        assert_eq!(
            inbox.offer(
                delivery(b"", QoS::AtMostOnce),
                true,
                QoS::ExactlyOnce,
                &config
            ),
            Offer::Ready
        );
        assert!(matches!(
            inbox.next_outbound(&config, Duration::ZERO),
            Some(Outbound::Publish { id: None, .. })
        ));
        for id in [u16::MAX, 1] {
            assert_eq!(
                inbox.offer(
                    delivery(b"", QoS::AtLeastOnce),
                    true,
                    QoS::ExactlyOnce,
                    &config
                ),
                Offer::Ready
            );
            assert_publish_id(&mut inbox, &config, id);
        }
    }

    #[test]
    fn packet_id_wrap_skips_live_flight_queue_and_bridge_control_ids() {
        let config = BrokerConfig {
            max_inflight_messages: 1,
            ..BrokerConfig::default()
        };
        let mut inbox = Inbox::default();
        let offer = |inbox: &mut Inbox| {
            inbox.offer(
                delivery(b"publish", QoS::AtLeastOnce),
                true,
                QoS::ExactlyOnce,
                &config,
            )
        };
        assert_eq!(offer(&mut inbox), Offer::Ready);
        assert_publish_id(&mut inbox, &config, 1);
        assert_eq!(offer(&mut inbox), Offer::Queued);
        let control = inbox.reserve_bridge_mid().unwrap();
        assert_eq!(control.get(), 3);

        let encoded = rmp_serde::to_vec(&inbox).unwrap();
        let mut inbox: Inbox = rmp_serde::from_slice(&encoded).unwrap();
        inbox.restore_mids();
        inbox.last_mid = u16::MAX;
        assert_eq!(offer(&mut inbox), Offer::Queued);
        assert!(inbox.ack(PacketId::new(1).unwrap(), Ack::Acknowledged, &config));
        assert_publish_id(&mut inbox, &config, 2);
        assert!(inbox.ack(PacketId::new(2).unwrap(), Ack::Acknowledged, &config));
        assert_publish_id(&mut inbox, &config, 4);

        inbox.release_bridge_mid(control);
        inbox.last_mid = 2;
        assert_eq!(inbox.reserve_bridge_mid(), Some(control));
    }

    #[test]
    fn occupied_mid_runs_split_merge_and_find_the_same_next_gap_across_wrap() {
        let mut inbox = Inbox {
            last_mid: 4,
            occupied_mids: MidRuns {
                ranges: BTreeMap::from([(1, 2), (4, u16::MAX)]),
                ..MidRuns::default()
            },
            ..Inbox::default()
        };
        let gap = inbox.reserve_bridge_mid().unwrap();
        assert_eq!(gap.get(), 3);
        assert_eq!(inbox.occupied_mids.ranges, BTreeMap::from([(1, u16::MAX)]));
        assert_eq!(inbox.allocate_mid(), None);

        inbox.occupied_mids.remove(PacketId::new(500).unwrap());
        assert_eq!(
            inbox.occupied_mids.ranges,
            BTreeMap::from([(1, 499), (501, u16::MAX)])
        );
        assert_eq!(inbox.allocate_mid().unwrap().get(), 500);
        inbox.release_bridge_mid(gap);
        assert_eq!(inbox.allocate_mid(), Some(gap));
    }

    #[test]
    fn ack_positions_preserve_deque_order_and_rebuild_on_restore() {
        let config = BrokerConfig {
            max_inflight_messages: 6,
            ..BrokerConfig::default()
        };
        let mut inbox = Inbox::default();
        let message = delivery(b"payload", QoS::AtLeastOnce);
        for _ in 0..12 {
            inbox.offer(message.clone(), true, QoS::ExactlyOnce, &config);
        }
        let id = |n| PacketId::new(n).unwrap();
        assert_publish_id(&mut inbox, &config, 1);
        assert!(inbox.ack(id(10), Ack::Acknowledged, &config)); // queued middle
        assert!(inbox.ack(id(2), Ack::Acknowledged, &config)); // shift shorter front
        assert!(inbox.ack(id(6), Ack::Acknowledged, &config)); // shift shorter back
        assert!(inbox.ack(id(1), Ack::Acknowledged, &config)); // advance head and promote

        let bytes = rmp_serde::to_vec(&inbox).unwrap();
        let mut restored: Inbox = rmp_serde::from_slice(&bytes).unwrap();
        restored.restore_mids();
        assert_eq!(rmp_serde::to_vec(&restored).unwrap(), bytes);
        for mut broker in [inbox, restored] {
            for (queue, positions) in [
                (&broker.in_flight, &broker.flight_positions),
                (&broker.queued, &broker.queue_positions),
            ] {
                for (index, entry) in queue.iter().enumerate() {
                    assert_eq!(positions.get(queue, entry.id.unwrap()), Some(index));
                }
            }
            for expected in [3, 4, 5, 7, 8, 9, 11, 12] {
                assert_publish_id(&mut broker, &config, expected);
                assert!(broker.ack(id(expected), Ack::Acknowledged, &config));
            }
            assert_eq!(broker.outgoing_count(), 0);
            assert!(broker.occupied_mids.ranges.is_empty());
        }
    }

    #[test]
    fn duplicate_imported_mid_remains_occupied_until_last_delivery_is_removed() {
        let config = BrokerConfig::default();
        let message = delivery(b"publish", QoS::AtLeastOnce);
        let id = PacketId::new(1).unwrap();
        let record = PersistentOutgoing {
            message: Some(0),
            id: Some(id),
            qos: QoS::AtLeastOnce,
            retain: false,
            dup: false,
            release: false,
            queued: false,
            identifier: 0,
        };
        let mut session = PersistentSession {
            publisher: message.message.source.clone(),
            last_mid: u16::MAX,
            expiry_interval: None,
            expires: None,
            bridge: None,
            subscriptions: Vec::new(),
            outgoing: vec![record.clone(), record],
            incoming: Vec::new(),
        };
        let mut inbox = Inbox::restore_persisted(
            &mut session,
            std::slice::from_ref(&message.message),
            &config,
            Duration::ZERO,
        );
        assert_publish_id(&mut inbox, &config, 1);
        assert!(inbox.ack(id, Ack::Acknowledged, &config));
        let bytes = rmp_serde::to_vec(&inbox).unwrap();
        let mut restored: Inbox = rmp_serde::from_slice(&bytes).unwrap();
        restored.restore_mids();

        for mut inbox in [inbox, restored] {
            let bridge_id = inbox.reserve_bridge_mid().unwrap();
            assert_eq!(bridge_id.get(), 2);
            assert_publish_id(&mut inbox, &config, 1);
            assert!(inbox.ack(id, Ack::Acknowledged, &config));
            inbox.release_bridge_mid(bridge_id);
            inbox.last_mid = u16::MAX;
            assert_eq!(inbox.reserve_bridge_mid(), Some(id));
        }
    }

    #[test]
    fn retained_body_selection_matches_mixed_qos_and_byte_admission() {
        let config = BrokerConfig {
            max_inflight_messages: 2,
            max_inflight_bytes: 7,
            max_queued_bytes: 5,
            max_queued_messages: 3,
            ..Default::default()
        };
        for maximum in [None, Some(1), Some(3)] {
            for max_qos in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce] {
                let make_inbox = || {
                    let mut inbox = Inbox {
                        receive_maximum: maximum,
                        ..Inbox::default()
                    };
                    inbox.offer(delivery(b"old", QoS::AtLeastOnce), true, max_qos, &config);
                    inbox.next_outbound(&config, Duration::ZERO);
                    inbox
                };
                let initial = make_inbox();
                let mut admit = initial.replay_admission(max_qos, &config);
                let mut actual = make_inbox();
                for (qos, value) in [
                    (QoS::AtLeastOnce, b"large value".as_slice()),
                    (QoS::ExactlyOnce, b"more"),
                    (QoS::AtMostOnce, b"q0"),
                    (QoS::AtLeastOnce, b"q1"),
                    (QoS::AtMostOnce, b"last"),
                    (QoS::ExactlyOnce, b"end"),
                ] {
                    let sent = actual.offer(delivery(value, qos), true, max_qos, &config);
                    assert_eq!(
                        admit(qos, value.len()),
                        matches!(sent, Offer::Ready | Offer::Queued)
                    );
                }
            }
        }
    }

    #[test]
    fn packet_id_exhaustion_drops_qos1_without_reusing_an_id() {
        let config = BrokerConfig {
            max_inflight_messages: 0,
            ..BrokerConfig::default()
        };
        let mut inbox = Inbox::default();
        let packet = delivery(b"publish", QoS::AtLeastOnce);
        for _ in 0..u16::MAX {
            assert_eq!(
                inbox.offer(packet.clone(), true, QoS::ExactlyOnce, &config),
                Offer::Ready
            );
        }
        assert_eq!(
            inbox.offer(packet.clone(), true, QoS::ExactlyOnce, &config),
            Offer::FirstDrop
        );
        assert_publish_id(&mut inbox, &config, 1);
        let first = PacketId::new(1).unwrap();
        assert!(inbox.ack(first, Ack::Acknowledged, &config));
        assert_eq!(inbox.reserve_bridge_mid(), Some(first));
    }

    #[test]
    fn expired_sent_publish_keeps_its_id_until_ack_or_connection_reset() {
        let config = BrokerConfig::default();
        let expiry = Duration::from_secs(1);
        let now = Duration::from_secs(2);
        for late_ack in [false, true] {
            let mut inbox = Inbox {
                receive_maximum: Some(1),
                ..Inbox::default()
            };
            let mut initial = delivery(b"expired", QoS::AtLeastOnce);
            Arc::make_mut(&mut initial.message).expires = Some(expiry);
            assert_eq!(
                inbox.offer(initial, true, QoS::ExactlyOnce, &config),
                Offer::Ready
            );
            assert_publish_id(&mut inbox, &config, 1);
            assert_eq!(inbox.expire(now), 1);
            assert!(inbox.next_expiry().is_none());
            let encoded = rmp_serde::to_vec(&inbox).unwrap();
            let mut inbox: Inbox = rmp_serde::from_slice(&encoded).unwrap();
            inbox.restore_mids();
            inbox.last_mid = u16::MAX;

            let offer = |inbox: &mut Inbox| {
                inbox.offer(
                    delivery(b"next", QoS::AtLeastOnce),
                    true,
                    QoS::ExactlyOnce,
                    &config,
                )
            };
            if late_ack {
                assert_eq!(offer(&mut inbox), Offer::Queued);
                assert!(inbox.ack(PacketId::new(1).unwrap(), Ack::Acknowledged, &config));
                assert_publish_id(&mut inbox, &config, 2);
            } else {
                inbox.reset_outbound();
                inbox.resume(|_, _| true, &config, now);
                assert_eq!(offer(&mut inbox), Offer::Ready);
                assert_publish_id(&mut inbox, &config, 1);
            }
        }
    }

    #[test]
    fn draining_backlog_recovers_queue_and_flight_capacity_without_reordering() {
        let config = BrokerConfig {
            max_inflight_messages: 512,
            ..BrokerConfig::default()
        };
        let mut inbox = Inbox::default();
        let packet = delivery(b"backlog", QoS::AtLeastOnce);
        for _ in 0..config.max_queued_messages {
            assert_eq!(
                inbox.offer(packet.clone(), false, QoS::ExactlyOnce, &config),
                Offer::Queued
            );
        }
        let count = u16::try_from(config.max_queued_messages).unwrap();
        for id in 1..=count {
            assert_publish_id(&mut inbox, &config, id);
            assert!(inbox.ack(PacketId::new(id).unwrap(), Ack::Acknowledged, &config));
            if id == count - 10 {
                assert!(inbox.in_flight.capacity() <= 32);
                assert!(inbox.queued.capacity() <= 4);
            }
        }
        assert_eq!(inbox.next_outbound(&config, Duration::ZERO), None);
        assert!(inbox.in_flight.capacity() <= 4);
    }

    // lib/handle_pubrec.c: a PUBREC for a queued id must not mark that
    // message as received; otherwise it is never sent once promoted.
    #[test]
    fn pubrec_for_a_queued_id_leaves_the_message_unsent() {
        let config = BrokerConfig {
            max_inflight_messages: 1,
            ..BrokerConfig::default()
        };
        let mut inbox = Inbox::default();
        for expected in [Offer::Ready, Offer::Queued] {
            let offer = inbox.offer(
                delivery(b"", QoS::ExactlyOnce),
                true,
                QoS::ExactlyOnce,
                &config,
            );
            assert_eq!(offer, expected);
        }
        assert_publish_id(&mut inbox, &config, 1);
        let queued = PacketId::new(2).unwrap();
        assert!(inbox.ack(queued, Ack::Received, &config));
        let first = PacketId::new(1).unwrap();
        assert!(inbox.ack(first, Ack::Received, &config));
        assert!(inbox.ack(first, Ack::Completed, &config));
        assert_publish_id(&mut inbox, &config, 2);
    }

    // database.c: db__ready_for_flight and db__ready_for_queue count bytes
    // already accepted, including an extra flight allowance for online queues.
    #[test]
    fn byte_limits_cross_the_threshold_once_and_keep_queue_order() {
        let config = BrokerConfig {
            max_inflight_messages: 0,
            max_inflight_bytes: 3,
            max_queued_messages: 0,
            max_queued_bytes: 3,
            ..BrokerConfig::default()
        };
        let mut inbox = Inbox::default();
        let msg = delivery(b"four", QoS::AtLeastOnce);
        assert_eq!(
            inbox.offer(msg.clone(), true, QoS::ExactlyOnce, &config),
            Offer::Ready
        );
        assert_eq!(
            inbox.offer(msg.clone(), true, QoS::ExactlyOnce, &config),
            Offer::Queued
        );
        assert_eq!(
            inbox.offer(msg.clone(), true, QoS::ExactlyOnce, &config),
            Offer::Queued
        );
        assert_eq!(
            inbox.offer(msg.clone(), true, QoS::ExactlyOnce, &config),
            Offer::FirstDrop
        );
        assert_eq!(
            inbox.offer(msg, true, QoS::ExactlyOnce, &config),
            Offer::Dropped
        );
        for id in 1..=3 {
            assert_publish_id(&mut inbox, &config, id);
            assert!(inbox.next_outbound(&config, Duration::ZERO).is_none());
            assert!(inbox.ack(PacketId::new(id).unwrap(), Ack::Acknowledged, &config));
        }
        assert!(inbox.next_outbound(&config, Duration::ZERO).is_none());
    }

    #[test]
    fn offline_qos0_only_queue_stops_at_the_message_limit_and_drains() {
        let config = BrokerConfig {
            max_queued_messages: 2,
            queue_qos0_messages: true,
            ..BrokerConfig::default()
        };
        let mut inbox = Inbox::default();
        let message = delivery(b"qos0", QoS::AtMostOnce);
        for expected in [
            Offer::Queued,
            Offer::Queued,
            Offer::FirstDrop,
            Offer::Dropped,
        ] {
            assert_eq!(
                inbox.offer(message.clone(), false, QoS::ExactlyOnce, &config),
                expected
            );
        }
        assert_eq!(inbox.outgoing_count(), 2);
        for _ in 0..2 {
            assert!(matches!(
                inbox.next_outbound(&config, Duration::ZERO),
                Some(Outbound::Publish { id: None, .. })
            ));
        }
        assert!(inbox.next_outbound(&config, Duration::ZERO).is_none());
        assert_eq!(inbox.queue_stats, Counters::default());
        assert_eq!(inbox.flight_stats, Counters::default());
        assert_eq!(
            inbox.offer(message, false, QoS::ExactlyOnce, &config),
            Offer::Queued
        );
    }

    #[test]
    fn queued_qos0_bytes_still_count_after_database_and_standalone_restore() {
        let config = BrokerConfig {
            max_queued_bytes: 6,
            queue_qos0_messages: true,
            ..BrokerConfig::default()
        };
        let message = delivery(b"four", QoS::AtMostOnce);
        let mut inbox = Inbox::default();
        // Admit based on the existing payload bytes, so the second message
        // can cross the threshold, just as with QoS 1/2.
        for _ in 0..2 {
            assert_eq!(
                inbox.offer(message.clone(), false, QoS::ExactlyOnce, &config),
                Offer::Queued
            );
        }
        let mut persisted = PersistentSession {
            publisher: message.message.source.clone(),
            last_mid: 0,
            expiry_interval: None,
            expires: None,
            bridge: None,
            subscriptions: Vec::new(),
            outgoing: Vec::new(),
            incoming: Vec::new(),
        };
        inbox.persist_into(&mut persisted, Duration::ZERO, |_| 0);
        let restored = Inbox::restore_persisted(
            &mut persisted,
            std::slice::from_ref(&message.message),
            &config,
            Duration::ZERO,
        );
        let snapshot = rmp_serde::to_vec(&inbox).unwrap();
        let decoded: Inbox = rmp_serde::from_slice(&snapshot).unwrap();
        let qos1 = delivery(b"next", QoS::AtLeastOnce);
        for mut inbox in [restored, decoded] {
            assert_eq!(
                inbox.offer(qos1.clone(), false, QoS::ExactlyOnce, &config),
                Offer::FirstDrop
            );
            inbox.resume(|_, _| false, &config, Duration::ZERO);
            assert_eq!(inbox.outgoing_count(), 0);
            assert_eq!(
                inbox.offer(qos1.clone(), false, QoS::ExactlyOnce, &config),
                Offer::Queued
            );
        }
    }

    #[test]
    fn native_restart_resumes_expired_qos2_handshakes_without_payload() {
        use crate::persistence::PersistentState;

        let config = BrokerConfig {
            max_inflight_messages: 1,
            ..BrokerConfig::default()
        };
        let deadline = Duration::from_secs(10);
        let mut expiring = delivery(b"expired", QoS::ExactlyOnce);
        Arc::make_mut(&mut expiring.message).broker_expires = Some(deadline);
        let mut next = delivery(b"next", QoS::AtLeastOnce);
        Arc::make_mut(&mut next.message).broker_expires = Some(deadline + Duration::from_secs(1));
        let release_id = PacketId::new(1).unwrap();
        let incoming_id = PacketId::new(10).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("handshakes.mqx");

        for (save_at, swept) in [(Duration::ZERO, false), (deadline, false), (deadline, true)] {
            let mut inbox = Inbox::default();
            assert_eq!(
                inbox.offer(expiring.clone(), true, QoS::ExactlyOnce, &config),
                Offer::Ready
            );
            assert_publish_id(&mut inbox, &config, 1);
            assert!(inbox.ack(release_id, Ack::Received, &config));
            assert_eq!(
                inbox.offer(next.clone(), true, QoS::ExactlyOnce, &config),
                Offer::Queued
            );
            assert!(matches!(
                inbox.receive(incoming_id, expiring.message.clone(), &config),
                Receive::Accepted
            ));
            if swept {
                assert_eq!(inbox.expire(deadline), 2);
            }

            let mut image = PersistentState::default();
            let mut session = PersistentSession {
                publisher: expiring.message.source.clone(),
                last_mid: 0,
                expiry_interval: None,
                expires: None,
                bridge: None,
                subscriptions: Vec::new(),
                outgoing: Vec::new(),
                incoming: Vec::new(),
            };
            inbox.persist_into(&mut session, save_at, |message| {
                if let Some(index) = image
                    .messages
                    .iter()
                    .position(|other| Arc::ptr_eq(other, message))
                {
                    return index;
                }
                let index = image.messages.len();
                image.messages.push(message.clone());
                index
            });
            image.sessions.push(session);
            assert_eq!(
                image.counts().messages,
                if save_at < deadline { 2 } else { 1 }
            );
            image.write_snapshot(&path).unwrap();
            let mut image = PersistentState::read_snapshot(&path).unwrap().unwrap();
            let mut restored = Inbox::restore_persisted(
                &mut image.sessions[0],
                &image.messages,
                &config,
                deadline,
            );

            assert_eq!(
                restored.next_outbound(&config, deadline),
                Some(Outbound::Release(release_id))
            );
            assert!(restored.next_outbound(&config, deadline).is_none());
            assert!(restored.ack(release_id, Ack::Completed, &config));
            assert!(matches!(
                restored.next_outbound(&config, deadline),
                Some(Outbound::Publish { delivery, .. }) if delivery.message.payload == b"next"[..]
            ));

            assert!(
                !restored.simple_qos1(),
                "expired inbound MID is still reserved"
            );
            assert!(
                restored.release(incoming_id).is_none(),
                "no expired payload to route"
            );
            assert!(restored.simple_qos1());
        }
    }
}
