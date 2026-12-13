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
    // Filter edits are tracked by sub_order, separately from the inbox.
    pub(super) fn editing_filters(&mut self, id: &Arc<str>) -> Option<&mut Session> {
        self.entries.get_mut(id)
    }
    pub(super) fn for_action(&mut self, lease: &Lease, op: &Operation) -> Option<&mut Session> {
        let session = self.entries.get_mut(&lease.id)?;
        if session.owner.is_none() || session.epoch != lease.epoch {
            return None;
        }
        if self.changed.position == 0 {
            return Some(session);
        }
        match op {
            // Fan-out marks receivers separately, including a sender
            // subscribed to its own topic.
            Operation::Unsubscribe(_)
            | Operation::IotLifecycleUnsubscribe(..)
            | Operation::Subscribe(..)
            | Operation::Forward(..)
            | Operation::ForwardBirth { .. }
            | Operation::IotForward(..) => return Some(session),
            Operation::Receive(p)
            | Operation::ReceiveAdmitted(p)
            | Operation::ReceiveBirth { publication: p, .. }
            | Operation::IotReceive(p, ..)
                if p.packet.qos == QoS::AtMostOnce
                    || (p.packet.qos == QoS::AtLeastOnce
                        && session.inbox.as_ref().is_none_or(Inbox::simple_qos1)) =>
            {
                return Some(session);
            }
            _ => (),
        }
        self.changed.mark(&lease.id);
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
    fn take_through(&mut self, pos: i64) -> impl Iterator<Item = K> {
        self.keys
            .extract_if(.., move |_, at| *at <= pos)
            .map(|(key, _)| key)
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

// Keep the last edit per primary key. A reset discards earlier edits, but
// must outlive a clean start that reuses the same client ID before commit.
#[derive(Debug, Default)]
pub(super) struct FilterChanges {
    position: i64,
    clients: BTreeMap<Arc<str>, FilterEdits>,
}

#[derive(Debug, Default)]
struct FilterEdits {
    reset: i64,
    rows: BTreeMap<u64, (i64, Option<FilterRow>)>,
}

impl FilterChanges {
    pub(super) fn reset(&mut self, id: &Arc<str>) {
        if self.position != 0 {
            self.clients.insert(
                id.clone(),
                FilterEdits {
                    reset: self.position,
                    rows: BTreeMap::new(),
                },
            );
        }
    }

    pub(super) fn remove(&mut self, id: &Arc<str>, order: u64) {
        if self.position != 0 {
            self.clients
                .entry(id.clone())
                .or_default()
                .rows
                .insert(order, (self.position, None));
        }
    }

    pub(super) fn set(
        &mut self,
        id: &Arc<str>,
        filter: &Arc<str>,
        order: u64,
        rotation: u64,
        sub: Subscription,
    ) {
        if self.position == 0 {
            return;
        }
        let row = FilterRow {
            filter: filter.clone(),
            order,
            rotation,
            qos: sub.qos,
            bridge: sub.bridge,
            no_local: sub.no_local,
            retain_as_published: sub.retain_as_published,
            identifier: sub.identifier,
        };
        self.clients
            .entry(id.clone())
            .or_default()
            .rows
            .insert(order, (self.position, Some(row)));
    }

    fn materialized(&mut self, position: i64) {
        self.clients.retain(|_, edits| {
            edits.rows.retain(|_, (at, _)| *at > position);
            edits.reset > position || !edits.rows.is_empty()
        });
    }
}

#[derive(Debug, Clone)]
pub(crate) struct FilterRow {
    pub filter: Arc<str>,
    pub order: u64,
    pub rotation: u64,
    pub qos: QoS,
    pub bridge: bool,
    pub no_local: bool,
    pub retain_as_published: bool,
    pub identifier: u32,
}

pub(crate) struct Client {
    pub prefix: usize,
    pub session: SessionRow,
    pub packets: Vec<Packet<'static>>,
}

// Local only. A mutable borrow invalidates the previous encoding even if
// the caller changes a value in place without changing a collection's size.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Tracked<T> {
    value: T,
    #[serde(skip)]
    revision: u64,
}

impl<T> Deref for Tracked<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> std::ops::DerefMut for Tracked<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.revision += 1;
        &mut self.value
    }
}

impl<T> Tracked<Option<T>> {
    // Checking a disabled service or an idle deadline isn't a mutation.
    pub(super) fn active_mut(&mut self, active: impl FnOnce(&T) -> bool) -> Option<&mut T> {
        if self.value.as_ref().is_some_and(active) {
            self.as_mut()
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Revisions {
    security: [u64; 4],
    iot: [u64; 5],
}

pub(crate) struct Metadata<T = Vec<u8>> {
    pub runtime: Vec<u8>,
    pub security: T,
    pub telemetry: Vec<u8>,
    pub iot: T,
}

pub(crate) type MetadataDelta = Metadata<Option<Vec<u8>>>;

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
        self.filter_changes.position = position;
        self.retained.changed.position = position;
    }

    pub(crate) fn materialized(&mut self, position: i64) -> Result<(), rmp_serde::encode::Error> {
        for id in self.sessions.changed.take_through(position) {
            Self::park_inbox(&mut self.sessions.entries, &mut self.queue_expiry, &id);
        }
        self.filter_changes.materialized(position);
        let mut changes = std::mem::take(&mut self.retained.changed);
        for topic in changes.take_through(position) {
            self.retained.park(&topic)?;
        }
        self.retained.changed = changes;
        Ok(())
    }

    fn park_inbox(entries: &mut BTreeMap<Arc<str>, Session>, expiry: &mut QueueExpiry, id: &str) {
        if let Some(session) = entries.get_mut(id)
            && session.can_park()
            && let Some(inbox) = session.inbox.as_mut()
        {
            let old = inbox.parked_usage();
            inbox.park();
            expiry.replace_parked(old, inbox.parked_usage());
            expiry.update(session);
        }
    }

    pub(crate) fn park_unchanged(&mut self, id: &str) {
        // A fenced claim or stale clock tick may never touch the rows it
        // requested. Only re-park immediately if there is no uncommitted tail.
        if !self.sessions.changed.keys.contains_key(id) {
            Self::park_inbox(&mut self.sessions.entries, &mut self.queue_expiry, id);
        }
    }

    pub(crate) fn parked_rows(&self, id: &str) -> usize {
        self.sessions
            .get(id)
            .and_then(|s| s.inbox.as_ref())
            .map_or(0, Inbox::parked_rows)
    }

    pub(crate) fn thaw(&mut self, id: &str, prefix: Inbox) -> Result<(), ClusterError> {
        let session = self
            .sessions
            .entries
            .get_mut(id)
            .ok_or_else(|| invalid("missing offline session"))?;
        let inbox = session
            .inbox
            .as_mut()
            .ok_or_else(|| invalid("missing offline inbox"))?;
        let parked = inbox.parked_usage();
        inbox.thaw(prefix)?;
        self.queue_expiry.replace_parked(parked, (0, 0));
        self.queue_expiry.update(session);
        Ok(())
    }

    pub(crate) fn exchange_retained(&mut self, value: Arc<Message>) -> Option<Arc<Message>> {
        self.retained.swap_body(value)
    }

    pub(crate) fn plan_reads(&self, command: &Command, local: Owner) -> Reads {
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
        let mut act = |lease: &Lease, operation: &Operation, first: bool| {
            let (filters, now, reset) = match operation {
                Operation::Subscribe(filters, now) => (filters, now, false),
                Operation::BridgePrepare { filters, now, .. } => (filters, now, true),
                _ => return,
            };
            let current = self.claimed_session(lease);
            if !self.retained.has_messages() || first && current.is_none() {
                return;
            }
            let root = !reset && current.is_some_and(|s| s.internal_bridge.is_none());
            let acl = self.acl_at(VerdictContext::new(*now));
            // Later commands can change the lease, ACL pins, filters and
            // quotas. Only spend a budget when the current view is exact.
            let stable = current.filter(|s| first && !reset && s.publisher.external.is_none());
            let direct = stable.filter(|s| s.internal_bridge.is_none() && s.pending.is_empty());
            let mut reserve = direct.and_then(|s| {
                s.inbox
                    .as_ref()
                    .map(|inbox| inbox.replay_admission(s.max_qos, &self.config))
            });
            let mut remote = direct.is_some_and(|s| s.inbox.is_none() && s.owner != Some(local));
            let check_sources =
                self.config.check_retain_source && self.retained.has_external_source();
            if remote && !check_sources {
                return;
            }
            let (mut messages, mut bytes) = (self.queue_expiry.messages, self.queue_expiry.bytes);
            let mut added = BTreeSet::new();
            let mut counts = self.subscriptions;
            for request in filters {
                let Some((group, path)) = split_filter(&request.filter) else {
                    break;
                };
                if validate_topic_filter(path).is_err() {
                    break;
                }
                if first
                    && !reset
                    && let Some(session) = current
                {
                    let name = request.filter.as_str();
                    let existed = session.filters.contains_key(name) || added.contains(name);
                    if request.retain_handling == 1 && existed
                        || !existed
                            && subscription_limit(
                                self.config.storage,
                                counts,
                                session.filters.len() + added.len(),
                            )
                        || stable.is_some()
                            && acl.session_check(session, name, Access::Subscribe)
                                == AclDecision::Deny
                    {
                        continue;
                    }
                    if !existed && stable.is_some() && filters.len() > 1 {
                        added.insert(name);
                        counts[usize::from(group.is_some())] += 1;
                    }
                }
                if group.is_some() || request.retain_handling == 2 {
                    continue;
                }
                // Earlier filters can remove the last expired child of a
                // dollar root, changing whether a later /# visits the parent.
                if filters.len() > 1 && path.starts_with('$') {
                    reserve = None;
                }
                self.retained.inspect(
                    path,
                    *now,
                    root,
                    self.config.retain_max_age,
                    |id| self.sessions.contains_key(id),
                    |message| {
                        if self.config.iot.is_some() && aws::reserved(&message.topic) {
                            return true;
                        }
                        let size = message.payload_len();
                        if first
                            && !reset
                            && current.is_some_and(|s| s.inbox.is_some())
                            && !QueueExpiry::fits(self.config.storage, messages, bytes, size)
                        {
                            return true;
                        }
                        if let Some(session) = stable {
                            if acl.session_check(session, &message.topic, Access::Read)
                                == AclDecision::Deny
                            {
                                return true;
                            }
                            if check_sources && message.source.external.is_some() {
                                // An unresolved source check can park this and
                                // later packets on every node, even for a
                                // transient subscriber on another broker.
                                reserve = None;
                                remote = false;
                                return retained(message);
                            }
                            if remote
                                || acl.retained_source(&self.config, message, None)
                                    == AclDecision::Deny
                            {
                                return true;
                            }
                            if let Some(admit) = &mut reserve {
                                if !admit(
                                    outgoing_qos(message.qos, request.qos, &self.config),
                                    size,
                                ) {
                                    return true;
                                }
                                messages += 1;
                                bytes += size as u64;
                            }
                        }
                        retained(message)
                    },
                );
            }
        };
        match command {
            Command::Claim { request, .. } => claim(request),
            Command::Act(lease, op) => act(lease, op, true),
            Command::Batch(batch) | Command::EagerBatch(batch) => {
                let mut first = true;
                for entry in batch {
                    match entry {
                        BatchEntry::Claim { request, .. } => {
                            claim(request);
                            first = false;
                        }
                        BatchEntry::Act(entry) => {
                            for op in &entry.operations {
                                act(&entry.lease, op, first);
                                first = false;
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
            .map(move |id| (id, self.sessions.get(id).map(Session::rows).transpose()))
    }

    pub(crate) fn changed_filters(
        &self,
        after: i64,
    ) -> impl Iterator<
        Item = (
            &Arc<str>,
            bool,
            impl Iterator<Item = (u64, Option<&FilterRow>)>,
        ),
    > {
        self.filter_changes
            .clients
            .iter()
            .filter_map(move |(id, edits)| {
                // An absent session loses its children via the FK cascade.
                if edits.reset != 0 && !self.sessions.contains_key(id) {
                    return None;
                }
                let reset = after != 0 && edits.reset > after;
                let rows = edits.rows.iter().filter_map(move |(&order, (at, row))| {
                    (*at > after && (row.is_some() || (after != 0 && !reset)))
                        .then_some((order, row.as_ref()))
                });
                Some((id, reset, rows))
            })
    }

    pub(crate) fn changed_retained(&self, after: i64) -> impl Iterator<Item = ChangedTopic<'_>> {
        self.retained
            .changed
            .after(after)
            .map(|topic| (topic.as_ref(), self.retained.ordered(topic)))
    }

    // These are broker-wide counters, policy and extension state, never client
    // inboxes, subscriptions or retained payloads. Rotation lives in the filter rows.
    pub(crate) fn metadata(
        &self,
        prior: Option<Revisions>,
    ) -> Result<(Revisions, MetadataDelta), rmp_serde::encode::Error> {
        let revisions = Revisions {
            security: [
                self.acl_text.revision,
                self.dynamic_security.revision,
                self.verdicts.revision,
                self.pending_wills.revision,
            ],
            iot: [
                self.iot.revision,
                self.iot_connections.revision,
                self.iot_lifecycle.revision,
                self.last_iot_epoch,
                self.iot_authorizers.revision,
            ],
        };
        let runtime = rmp_serde::to_vec(&(
            &self.nodes,
            self.last_epoch,
            (self.last_message, self.last_publication),
            self.last_subscription,
            self.groups.len(),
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
        let security = prior
            .is_none_or(|p| p.security != revisions.security)
            .then(|| {
                rmp_serde::to_vec(&(
                    &self.acl_text,
                    &self.dynamic_security,
                    &self.verdicts,
                    &self.pending_wills,
                ))
            })
            .transpose()?;
        let telemetry = rmp_serde::to_vec(&(&self.sys, &self.sys_counters))?;
        let iot = prior
            .is_none_or(|p| p.iot != revisions.iot)
            .then(|| {
                rmp_serde::to_vec(&(
                    &self.iot,
                    &self.iot_connections,
                    &self.iot_lifecycle,
                    self.last_iot_epoch,
                    &self.iot_authorizers,
                ))
            })
            .transpose()?;
        Ok((
            revisions,
            Metadata {
                runtime,
                security,
                telemetry,
                iot,
            },
        ))
    }

    pub(crate) fn load_metadata(
        &mut self,
        pos: u64,
        metadata: Metadata,
    ) -> Result<(), ClusterError> {
        self.applied = pos;
        let (client_count, group_count, subscriptions, retained_count): (
            usize,
            usize,
            [usize; 2],
            i64,
        );
        (
            self.nodes,
            self.last_epoch,
            (self.last_message, self.last_publication),
            self.last_subscription,
            group_count,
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
        self.retained.restore_order();
        let mut filter_count = 0;
        for session in self.sessions.values() {
            filter_count += session.filters.len();
            if let Some(inbox) = &session.inbox {
                inbox.validate_cursor()?;
            }
        }
        // Rows arrive in client-key order. Only a restart needs to sort;
        // rotating a live group rewrites just the member moved to its tail.
        let mut members = 0;
        let mut ranks = Vec::new();
        for group in self.groups.values_mut() {
            members += group.members.len();
            for (id, entry) in &group.members {
                if entry.order <= group.order || entry.order > self.last_subscription {
                    return Err(invalid("invalid shared subscription order"));
                }
                if group.members.len() > 1 {
                    ranks.push((entry.order, id.clone()));
                }
            }
            ranks.sort_unstable_by_key(|(rank, _)| *rank);
            let mut previous = 0;
            for (rank, id) in ranks.drain(..) {
                if rank == previous {
                    return Err(invalid("duplicate shared subscription order"));
                }
                group.members.to_back(&id).unwrap();
                previous = rank;
            }
        }
        if self.sessions.len() != client_count
            || self.groups.len() != group_count
            || members != subscriptions[1]
            || self.retained.count() != retained_count
            || filter_count != subscriptions.iter().sum::<usize>()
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
        let (name, path) =
            split_filter(&row.filter).ok_or_else(|| invalid("invalid stored subscription"))?;
        let filter = if let Some(name) = name {
            let key = SharedKey {
                name: name.into(),
                filter: path.into(),
            };
            let group = self.groups.entry(key).or_insert_with(|| SharedGroup {
                order: row.order,
                filter: row.filter.clone(),
                members: SharedMembers::default(),
            });
            if row.order != group.order || row.order == 0 {
                return Err(invalid("inconsistent shared subscription group"));
            }
            group.members.replace(
                session.publisher.id.clone(),
                IndexedSubscription {
                    order: row.rotation,
                    subscription,
                },
            );
            group.filter.clone()
        } else {
            if row.rotation != 0 {
                return Err(invalid("rotation on a non-shared subscription"));
            }
            row.filter
        };
        if session
            .filters
            .insert(
                filter,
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
