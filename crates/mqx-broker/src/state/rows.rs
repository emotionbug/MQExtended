//! SQL storage tracks changes only on shared-database brokers. An update is
//! tagged with its journal position so a new coordinator can resume mid-batch.
use super::*;
use crate::{ClusterError, inbox::rows::Packet};
use std::{collections::btree_map, ops::Deref};

type ChangedClient<'a> = (
    &'a Arc<str>,
    Result<Option<Client>, rmp_serde::encode::Error>,
);
type ChangedTopic<'a> = (&'a str, Option<(Vec<u64>, Arc<Message>)>);

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct Sessions {
    entries: BTreeMap<Arc<str>, Session>,
    #[serde(skip)]
    changed: Changes<Arc<str>>,
}

// Immutable access needs no tracking. All paths that can mutate a session,
// including fan-out and expiry, must pass through one of the methods below.
impl Deref for Sessions {
    type Target = BTreeMap<Arc<str>, Session>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl Sessions {
    pub(super) fn get_mut(&mut self, id: &str) -> Option<&mut Session> {
        let session = self.entries.get_mut(id)?;
        self.changed.mark(&session.publisher.id);
        Some(session)
    }
    pub(super) fn entry(&mut self, id: Arc<str>) -> btree_map::Entry<'_, Arc<str>, Session> {
        self.changed.mark(&id);
        self.entries.entry(id)
    }
    pub(super) fn insert(&mut self, id: Arc<str>, session: Session) -> Option<Session> {
        self.changed.mark(&id);
        self.entries.insert(id, session)
    }
    pub(super) fn remove(&mut self, id: &Arc<str>) -> Option<Session> {
        self.changed.mark(id);
        self.entries.remove(id)
    }
    pub(super) fn values_mut(&mut self) -> btree_map::ValuesMut<'_, Arc<str>, Session> {
        if self.changed.position != 0 {
            for id in self.entries.keys() {
                self.changed.mark(id);
            }
        }
        self.entries.values_mut()
    }
    pub(super) fn iter_mut(&mut self) -> btree_map::IterMut<'_, Arc<str>, Session> {
        debug_assert_eq!(
            self.changed.position, 0,
            "only used while rebuilding indexes"
        );
        self.entries.iter_mut()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Changes<K> {
    pub(crate) position: i64,
    keys: BTreeMap<K, i64>,
}

impl<K: Ord + Clone> Changes<K> {
    pub(crate) fn mark(&mut self, key: &K) {
        if self.position != 0 {
            self.keys.insert(key.clone(), self.position);
        }
    }
    pub(crate) fn after(&self, pos: i64) -> impl Iterator<Item = &K> {
        self.keys
            .iter()
            .filter_map(move |(key, &at)| (at > pos).then_some(key))
    }
    pub(crate) fn forget(&mut self, pos: i64) {
        self.keys.retain(|_, at| *at > pos);
    }
}

#[derive(Default)]
pub(crate) struct Reads {
    pub clients: BTreeMap<Arc<str>, usize>,
    pub messages: BTreeMap<[u8; 32], usize>,
}

pub(crate) struct SessionRow {
    pub client_id: Arc<str>,
    pub epoch: u64,
    pub owner_node: u64,
    pub persistent: bool,
    pub expires_at: u64,
    pub attributes: Vec<u8>,
}

pub(crate) struct FilterRow {
    pub filter: Arc<str>,
    pub order: u64,
    pub qos: QoS,
    pub bridge: bool,
    pub no_local: bool,
    pub retain_as_published: bool,
    pub identifier: u32,
}

pub(crate) struct Client {
    pub prefix: usize,
    pub session: SessionRow,
    pub filters: Vec<FilterRow>,
    pub packets: Vec<Packet<'static>>,
}

pub(crate) struct Metadata {
    pub runtime: Vec<u8>,
    pub security: Vec<u8>,
    pub telemetry: Vec<u8>,
    pub iot: Vec<u8>,
}

impl Session {
    fn can_park(&self) -> bool {
        // A live transport, a bridge or an outstanding ACL decision can
        // consume an inbox without first claiming this client.
        self.owner.is_none()
            && self.internal_bridge.is_none()
            && self.pending.is_empty()
            && self.publisher.external.is_none()
    }

    fn rows(&self) -> Result<Client, rmp_serde::encode::Error> {
        let attributes = rmp_serde::to_vec(&(
            &self.publisher,
            self.owner.map(|owner| owner.incarnation),
            self.bridge,
            self.max_qos,
            &self.will,
            self.expires,
            &self.v5,
            self.will_at,
            &self.internal_bridge,
            self.username_verified,
            self.inbox
                .as_ref()
                .map(|inbox| inbox.cursor(self.can_park())),
        ))?;
        let session = SessionRow {
            client_id: self.publisher.id.clone(),
            epoch: self.epoch,
            owner_node: self.owner.map_or(0, |o| o.node),
            persistent: self.persistent(),
            expires_at: self.expires.map_or(0, |d| d.as_secs()),
            attributes,
        };
        let filters = self
            .filters
            .iter()
            .map(|(filter, entry)| {
                let sub = entry.subscription;
                FilterRow {
                    filter: filter.clone(),
                    order: entry.order,
                    qos: sub.qos,
                    bridge: sub.bridge,
                    no_local: sub.no_local,
                    retain_as_published: sub.retain_as_published,
                    identifier: sub.identifier,
                }
            })
            .collect();
        let mut packets = Vec::new();
        if let Some(inbox) = &self.inbox {
            inbox.packets(&mut packets)?;
        }
        for pending in &self.pending {
            let d = &pending.packet;
            packets.push(Packet {
                kind: "pending_acl",
                phase: match pending.check {
                    PendingCheck::Allowed => "allowed",
                    PendingCheck::Read => "read",
                    PendingCheck::RetainedRead => "retained_read",
                    PendingCheck::RetainedSource => "retained_source",
                },
                id: None,
                duplicate: false,
                qos: d.qos,
                message: Some(d.message.clone()),
                attributes: rmp_serde::to_vec(&(d.retain, d.dedup_id, d.subscription_identifier))?,
            });
        }
        Ok(Client {
            prefix: self.inbox.as_ref().map_or(0, Inbox::parked_rows),
            session,
            filters,
            packets,
        })
    }
}

fn invalid(error: impl std::fmt::Display) -> ClusterError {
    ClusterError::Restore(error.to_string())
}

impl State {
    pub(crate) fn track_entry(&mut self, position: i64) {
        self.sessions.changed.position = position;
        self.retained.changed.position = position;
    }

    pub(crate) fn materialized(&mut self, position: i64) -> Result<(), rmp_serde::encode::Error> {
        for (id, &at) in &self.sessions.changed.keys {
            if at <= position
                && let Some(session) = self.sessions.entries.get_mut(id)
                && session.can_park()
                && let Some(inbox) = session.inbox.as_mut()
            {
                inbox.park();
            }
        }
        self.sessions.changed.forget(position);
        let mut changes = std::mem::take(&mut self.retained.changed);
        for (topic, &at) in &changes.keys {
            if at <= position {
                self.retained.park(topic)?;
            }
        }
        changes.forget(position);
        self.retained.changed = changes;
        Ok(())
    }

    pub(crate) fn parked_rows(&self, id: &str) -> usize {
        self.sessions
            .get(id)
            .and_then(|s| s.inbox.as_ref())
            .map_or(0, Inbox::parked_rows)
    }

    pub(crate) fn thaw(&mut self, id: &str, prefix: Inbox) -> Result<(), ClusterError> {
        self.sessions
            .entries
            .get_mut(id)
            .and_then(|s| s.inbox.as_mut())
            .ok_or_else(|| invalid("missing offline session"))?
            .thaw(prefix)
    }

    pub(crate) fn exchange_retained(&mut self, value: Arc<Message>) -> Option<Arc<Message>> {
        self.retained.swap_body(value)
    }

    pub(crate) fn plan_reads(&self, command: &Command) -> Reads {
        let mut reads = Reads::default();
        let mut claim = |request: &Claim| {
            let id = &request.publisher.id;
            let count = self.parked_rows(id);
            if !request.clean_start
                && count != 0
                && self.sessions[id].expires.is_none_or(|at| at > request.now)
            {
                reads.clients.insert(id.clone(), count);
            }
        };
        let mut retained = |msg: &Arc<Message>| {
            if let Some((key, size)) = msg.publication_id.stored.as_deref() {
                reads.messages.insert(*key, *size);
            }
            true
        };
        let mut act = |lease: &Lease, operation: &Operation| {
            let (filters, now, root) = match operation {
                Operation::Subscribe(filters, now) => (
                    filters,
                    now,
                    self.sessions
                        .get(&lease.id)
                        .is_none_or(|s| s.internal_bridge.is_none()),
                ),
                Operation::BridgePrepare { filters, now, .. } => (filters, now, false),
                _ => return,
            };
            for request in filters {
                if request.retain_handling != 2
                    && let Some((None, path)) = split_filter(&request.filter)
                    && validate_topic_filter(path).is_ok()
                {
                    self.retained.inspect(
                        path,
                        *now,
                        root,
                        self.config.retain_max_age,
                        |id| self.sessions.contains_key(id),
                        &mut retained,
                    );
                }
            }
        };
        match command {
            Command::Claim { request, .. } => claim(request),
            Command::Act(lease, op) => act(lease, op),
            Command::Batch(batch) | Command::EagerBatch(batch) => {
                for entry in batch {
                    match entry {
                        BatchEntry::Claim { request, .. } => claim(request),
                        BatchEntry::Act(entry) => {
                            for op in &entry.operations {
                                act(&entry.lease, op);
                            }
                        }
                    }
                }
            }
            Command::AdvanceClock { now, .. } | Command::Expire(now)
                if self.queue_expiry.at.is_some_and(|at| at <= *now) =>
            {
                for (_, id) in self
                    .queue_expiry
                    .deadlines
                    .iter()
                    .take_while(|(at, _)| at <= now)
                    .take(QUEUE_SWEEP_BATCH)
                {
                    let count = self.parked_rows(id);
                    if count != 0 {
                        reads.clients.insert(id.clone(), count);
                    }
                }
            }
            Command::Iot(r, _) | Command::IotAuthorizerPublish(r, _)
                if r.action == "GetRetainedMessage" =>
            {
                if let Some(message) = self
                    .retained
                    .get(&r.path.get(1..).unwrap_or_default().join("/"))
                    && !Retained::expired(
                        message,
                        Duration::from_secs(r.now),
                        self.config.retain_max_age,
                    )
                {
                    retained(message);
                }
            }
            _ => (),
        }
        reads
    }

    pub(crate) fn changed_clients(&self, after: i64) -> impl Iterator<Item = ChangedClient<'_>> {
        self.sessions
            .changed
            .after(after)
            .map(|id| (id, self.sessions.get(id).map(Session::rows).transpose()))
    }

    pub(crate) fn changed_retained(&self, after: i64) -> impl Iterator<Item = ChangedTopic<'_>> {
        self.retained
            .changed
            .after(after)
            .map(|topic| (topic.as_ref(), self.retained.ordered(topic)))
    }

    // These are broker-wide counters, policy and extension state, never client
    // inboxes, subscriptions or retained payloads. Preserve shared-group rotation.
    pub(crate) fn metadata(&self) -> Result<Metadata, rmp_serde::encode::Error> {
        let runtime = rmp_serde::to_vec(&(
            &self.nodes,
            self.last_epoch,
            (self.last_message, self.last_publication),
            self.last_subscription,
            &self.groups,
            self.retain_sweep,
            &self.pending_import,
            &self.limits,
            &self.storage_pressure,
            self.queue_expiry.at,
            self.clock,
            &self.clock_pending_losses,
            self.retained.last_order,
            self.sessions.len(),
            self.subscriptions,
            self.retained.count(),
        ))?;
        let security = rmp_serde::to_vec(&(
            &self.acl_text,
            &self.dynamic_security,
            &self.verdicts,
            &self.pending_wills,
        ))?;
        let telemetry = rmp_serde::to_vec(&(&self.sys, &self.sys_counters))?;
        let iot = rmp_serde::to_vec(&(
            &self.iot,
            &self.iot_connections,
            &self.iot_lifecycle,
            self.last_iot_epoch,
            &self.iot_authorizers,
        ))?;
        Ok(Metadata {
            runtime,
            security,
            telemetry,
            iot,
        })
    }

    pub(crate) fn load_metadata(
        &mut self,
        pos: u64,
        metadata: Metadata,
    ) -> Result<(), ClusterError> {
        self.applied = pos;
        let (client_count, subscriptions, retained_count): (usize, [usize; 2], i64);
        (
            self.nodes,
            self.last_epoch,
            (self.last_message, self.last_publication),
            self.last_subscription,
            self.groups,
            self.retain_sweep,
            self.pending_import,
            self.limits,
            self.storage_pressure,
            self.queue_expiry.at,
            self.clock,
            self.clock_pending_losses,
            self.retained.last_order,
            client_count,
            subscriptions,
            retained_count,
        ) = rmp_serde::from_slice(&metadata.runtime).map_err(invalid)?;
        if self.sessions.len() != client_count
            || self.retained.count() != retained_count
            || self
                .sessions
                .values()
                .map(|s| s.filters.len())
                .sum::<usize>()
                != subscriptions.iter().sum::<usize>()
        {
            return Err(invalid(
                "incomplete MQTT session, subscription or retained rows",
            ));
        }
        (
            self.acl_text,
            self.dynamic_security,
            self.verdicts,
            self.pending_wills,
        ) = rmp_serde::from_slice(&metadata.security).map_err(invalid)?;
        (self.sys, self.sys_counters) =
            rmp_serde::from_slice(&metadata.telemetry).map_err(invalid)?;
        (
            self.iot,
            self.iot_connections,
            self.iot_lifecycle,
            self.last_iot_epoch,
            self.iot_authorizers,
        ) = rmp_serde::from_slice(&metadata.iot).map_err(invalid)?;
        for session in self.sessions.values() {
            if let Some(inbox) = &session.inbox {
                inbox.validate_cursor()?;
            }
        }
        Ok(())
    }

    pub(crate) fn load_session(&mut self, row: SessionRow) -> Result<(), ClusterError> {
        let (
            publisher,
            incarnation,
            bridge,
            max_qos,
            will,
            expires,
            v5,
            will_at,
            internal_bridge,
            username_verified,
            cursor,
        ) = rmp_serde::from_slice(&row.attributes).map_err(invalid)?;
        let owner = Option::map(incarnation, |incarnation| Owner {
            node: row.owner_node,
            incarnation,
        });
        let session = Session {
            publisher,
            epoch: row.epoch,
            owner,
            bridge,
            max_qos,
            will,
            expires,
            v5,
            will_at,
            internal_bridge,
            username_verified,
            inbox: Option::map(cursor, Inbox::from_cursor),
            filters: BTreeMap::new(),
            clean_start: false,
            pending: VecDeque::new(),
            pending_bytes: 0,
            pending_deadlines: BTreeMap::new(),
        };
        if session.publisher.id != row.client_id
            || session.persistent() != row.persistent
            || session.expires.map_or(0, |d| d.as_secs()) != row.expires_at
            || (row.owner_node == 0) != session.owner.is_none()
        {
            return Err(invalid("inconsistent MQTT session row"));
        }
        if let Some(at) = expires {
            self.expirations
                .insert((at, row.epoch), row.client_id.clone());
        }
        if let Some(at) = will_at {
            self.wills.insert((at, row.epoch), row.client_id.clone());
        }
        if self.sessions.insert(row.client_id, session).is_some() {
            return Err(invalid("duplicate MQTT client ID"));
        }
        Ok(())
    }

    pub(crate) fn load_filter(&mut self, id: &str, row: FilterRow) -> Result<(), ClusterError> {
        let session = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| invalid("subscription without session"))?;
        let subscription = Subscription {
            qos: row.qos,
            bridge: row.bridge,
            no_local: row.no_local,
            retain_as_published: row.retain_as_published,
            identifier: row.identifier,
        };
        if session
            .filters
            .insert(
                row.filter,
                IndexedSubscription {
                    order: row.order,
                    subscription,
                },
            )
            .is_some()
        {
            return Err(invalid("duplicate subscription filter"));
        }
        Ok(())
    }

    pub(crate) fn load_packet(&mut self, id: &str, row: Packet<'_>) -> Result<(), ClusterError> {
        let session = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| invalid("delivery without session"))?;
        if row.kind == "pending_acl" {
            let check = match row.phase {
                "allowed" => PendingCheck::Allowed,
                "read" => PendingCheck::Read,
                "retained_read" => PendingCheck::RetainedRead,
                "retained_source" => PendingCheck::RetainedSource,
                _ => return Err(invalid("invalid pending ACL check")),
            };
            let packet = row
                .delivery()?
                .ok_or_else(|| invalid("missing ACL delivery"))?;
            session.pending.push_back(PendingDelivery { packet, check });
            Ok(())
        } else {
            session
                .inbox
                .as_mut()
                .ok_or_else(|| invalid("delivery without inbox"))?
                .restore_packet(row)
        }
    }

    pub(crate) fn load_retained(
        &mut self,
        path: &[u64],
        message: &Arc<Message>,
    ) -> Result<(), ClusterError> {
        self.retained.load_ordered(path, message)
    }
}
