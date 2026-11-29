use std::{cell::RefCell, sync::RwLock};

use mqx_auth::external::{AclAccess, AclIdentity, Binding, ExternalSecurity, Subject, Verdict};

use super::*;

/// The registry is installed locally before replay and shared across snapshot restores.
#[derive(Clone, Default)]
pub(crate) struct ExternalPlugins(Arc<RwLock<BTreeMap<u32, Arc<dyn ExternalSecurity>>>>);

impl std::fmt::Debug for ExternalPlugins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.read().unwrap().keys())
            .finish()
    }
}

impl ExternalPlugins {
    pub(crate) fn insert(&self, id: u32, plugin: Arc<dyn ExternalSecurity>) {
        self.0.write().unwrap().insert(id, plugin);
    }

    pub(crate) fn get(&self, id: u32) -> Option<Arc<dyn ExternalSecurity>> {
        self.0.read().unwrap().get(&id).cloned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct VerdictKey {
    pub(crate) plugin: u32,
    pub(crate) identity: AclIdentity,
    pub(crate) topic: Arc<str>,
    pub(crate) access: AclAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ResolvedVerdict {
    pub(crate) key: VerdictKey,
    pub(crate) verdict: Verdict,
    /// Zero is a single-use check: pin it for this apply, but never cache it.
    pub(crate) expires: Duration,
}

impl ResolvedVerdict {
    pub(super) fn sort(verdicts: &mut [Self]) {
        verdicts.sort_by(|left, right| left.key.cmp(&right.key));
    }

    fn single_use(&self) -> bool {
        self.expires.is_zero() || self.verdict == Verdict::Error
    }
}

/// An offline session and a will both resolve on the leader, but must not
/// consume each other's single-use checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum VerdictTarget {
    Session(Option<Owner>),
    Will,
}

impl VerdictTarget {
    pub(crate) fn owner(self) -> Option<Owner> {
        match self {
            Self::Session(owner) => owner,
            Self::Will => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum VerdictRequest {
    Cached(ResolvedVerdict),
    Missing(VerdictKey),
}

#[derive(Clone, Copy)]
pub(crate) enum SubscribeCheck<'a> {
    Filter(&'a str),
    Read(&'a str),
    Source(&'a str),
}

pub(crate) enum CheckStep {
    Done(Verdict),
    Query(VerdictRequest),
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct VerdictCache {
    entries: BTreeMap<VerdictKey, (Verdict, Duration)>,
    #[serde(skip)]
    deadlines: BTreeSet<(Duration, VerdictKey)>,
}

impl VerdictCache {
    fn lookup(&self, key: &VerdictKey, now: Duration) -> Option<(Verdict, Duration)> {
        self.entries
            .get(key)
            .copied()
            .filter(|&(_, expires)| now <= expires)
    }

    pub(super) fn insert(&mut self, verdicts: &[ResolvedVerdict], now: Duration) {
        for verdict in verdicts {
            if verdict.verdict == Verdict::Error
                || verdict.expires.is_zero()
                || verdict.expires < now
            {
                continue;
            }
            if let Some((_, old)) = self
                .entries
                .insert(verdict.key.clone(), (verdict.verdict, verdict.expires))
            {
                if old == verdict.expires {
                    continue;
                }
                self.deadlines.remove(&(old, verdict.key.clone()));
            }
            self.deadlines
                .insert((verdict.expires, verdict.key.clone()));
        }
    }

    pub(super) fn expire(&mut self, now: Duration) {
        while self.deadlines.first().is_some_and(|(at, _)| *at < now) {
            let (_, key) = self.deadlines.pop_first().unwrap();
            self.entries.remove(&key);
        }
    }

    pub(super) fn next_expiry(&self) -> Option<Duration> {
        self.deadlines
            .first()?
            .0
            .checked_add(Duration::from_nanos(1))
    }

    pub(super) fn rebuild_deadlines(&mut self) {
        self.deadlines = self
            .entries
            .iter()
            .map(|(key, &(_, at))| (at, key.clone()))
            .collect();
    }
}

pub(super) struct PinnedVerdicts<'a> {
    values: &'a [ResolvedVerdict],
    used: RefCell<Vec<bool>>,
    // Duplicate SQL checks share a key, not necessarily a result. Keep the
    // next single-use result and the last reusable fallback for that run.
    repeated: RefCell<BTreeMap<usize, (usize, Option<Verdict>)>>,
}

impl<'a> PinnedVerdicts<'a> {
    pub(super) fn new(values: &'a [ResolvedVerdict]) -> Self {
        Self {
            values,
            used: RefCell::default(),
            repeated: RefCell::default(),
        }
    }

    fn matches(
        &self,
        plugin: u32,
        identity: &AclIdentity,
        topic: &str,
        access: AclAccess,
    ) -> std::ops::Range<usize> {
        let query = (plugin, identity, topic, access);
        fn key(resolved: &ResolvedVerdict) -> (u32, &AclIdentity, &str, AclAccess) {
            let key = &resolved.key;
            (key.plugin, &key.identity, key.topic.as_ref(), key.access)
        }
        let start = self
            .values
            .partition_point(|resolved| key(resolved) < query);
        let end = if self.values.get(start).is_some_and(|v| key(v) == query) {
            start + 1 + self.values[start + 1..].partition_point(|v| key(v) == query)
        } else {
            start
        };
        start..end
    }

    fn consumed(&self, key: &VerdictKey) -> bool {
        let range = self.matches(key.plugin, &key.identity, &key.topic, key.access);
        match range.len() {
            0 => false,
            1 => self.used.borrow().get(range.start) == Some(&true),
            _ => self
                .repeated
                .borrow()
                .get(&range.start)
                .is_some_and(|&(next, _)| next != range.start),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct VerdictContext<'a> {
    pub(super) now: Duration,
    pinned: Option<&'a PinnedVerdicts<'a>>,
    single_use: bool,
}

impl<'a> VerdictContext<'a> {
    pub(super) fn new(now: Duration) -> Self {
        Self {
            now,
            pinned: None,
            single_use: false,
        }
    }

    pub(super) fn with_pins(self, pinned: &'a PinnedVerdicts<'a>, single_use: bool) -> Self {
        Self {
            pinned: Some(pinned),
            single_use,
            ..self
        }
    }

    fn lookup(
        self,
        plugin: u32,
        identity: &AclIdentity,
        topic: &str,
        access: AclAccess,
    ) -> Option<Verdict> {
        let pinned = self.pinned?;
        let range = pinned.matches(plugin, identity, topic, access);
        let first = pinned.values.get(range.clone())?.first()?;
        if range.len() == 1 {
            if !first.single_use() {
                return Some(first.verdict);
            }
            if !self.single_use {
                return None;
            }
            let mut used = pinned.used.borrow_mut();
            if used.is_empty() {
                used.resize(pinned.values.len(), false);
            }
            return (!std::mem::replace(&mut used[range.start], true)).then_some(first.verdict);
        }
        // plugin_acl_check.c: one uncached callback per check. Only single-use
        // pins preceding the first reusable pin can be consumed; later checks
        // see the last reusable verdict even on a non-consuming target.
        let mut runs = pinned.repeated.borrow_mut();
        let (next, fallback) = runs.entry(range.start).or_insert_with(|| {
            let fallback = pinned.values[range.clone()]
                .iter()
                .rfind(|v| !v.single_use())
                .map(|v| v.verdict);
            (range.start, fallback)
        });
        if self.single_use && *next < range.end && pinned.values[*next].single_use() {
            let verdict = pinned.values[*next].verdict;
            *next += 1;
            return Some(verdict);
        }
        *fallback
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum AclDecision {
    Allow,
    Deny,
    Error,
    Missing(VerdictKey),
}

impl Acls<'_> {
    pub(super) fn session_check(
        self,
        session: &Session,
        topic: &str,
        access: Access,
    ) -> AclDecision {
        if session.internal_bridge.is_some() {
            AclDecision::Allow
        } else {
            self.check(&session.publisher, topic, access, false, None)
        }
    }

    pub(super) fn check(
        self,
        publisher: &Publisher,
        topic: &str,
        access: Access,
        synthetic: bool,
        request: Option<&mut dyn FnMut(VerdictRequest)>,
    ) -> AclDecision {
        // plugin_acl_check.c: acl__check_dollar precedes every callback.
        if (topic.starts_with("$share") && matches!(access, Access::Read | Access::Write))
            || (topic.starts_with("$SYS")
                && access == Access::Write
                && !mqx_topic::matches("$SYS/broker/connection/+/state", topic).unwrap_or(false))
        {
            return AclDecision::Deny;
        }
        if publisher.device_target.is_some() {
            let (action, kind) = match access {
                Access::Read => ("iot:Receive", "topic"),
                Access::Write => ("iot:Publish", "topic"),
                Access::Subscribe => ("iot:Subscribe", "topicfilter"),
                Access::Unsubscribe => return AclDecision::Allow,
            };
            return if !topic.starts_with(crate::control::PREFIX)
                && self.device_allows(publisher, action, kind, topic)
            {
                AclDecision::Allow
            } else {
                AclDecision::Deny
            };
        }
        if let Some((id, binding)) = publisher.external {
            let plugins = self.plugins.0.read().unwrap();
            let Some(plugin) = plugins.get(&id) else {
                return AclDecision::Error;
            };
            let binding = if synthetic {
                Binding {
                    synthetic: true,
                    ..Binding::default()
                }
            } else {
                binding
            };
            let subject = Subject {
                client_id: &publisher.id,
                username: publisher.username.as_deref(),
                binding,
            };
            // plugin_v4.c: plugin_v4_acl_check runs acl__pre_check first.
            if !crate::external_acl_precheck(plugin.as_ref(), subject.client_id, subject.username) {
                return AclDecision::Deny;
            }
            let access = match access {
                Access::Read => AclAccess::Read,
                Access::Write => AclAccess::Write,
                Access::Subscribe => AclAccess::Subscribe,
                Access::Unsubscribe => return AclDecision::Allow,
            };
            let identity = plugin.acl_identity(subject);
            drop(plugins);
            if let Some(identity) = identity {
                let verdict =
                    if let Some(pinned) = self.context.lookup(id, &identity, topic, access) {
                        pinned
                    } else {
                        let key = VerdictKey {
                            plugin: id,
                            identity,
                            topic: topic.into(),
                            access,
                        };
                        match self.cache.lookup(&key, self.context.now) {
                            Some((verdict, expires)) => {
                                if let Some(request) = request {
                                    request(VerdictRequest::Cached(ResolvedVerdict {
                                        key,
                                        verdict,
                                        expires,
                                    }));
                                }
                                verdict
                            }
                            None => {
                                if let Some(request) = request {
                                    request(VerdictRequest::Missing(key.clone()));
                                }
                                return AclDecision::Missing(key);
                            }
                        }
                    };
                match verdict {
                    Verdict::Allow => return AclDecision::Allow,
                    Verdict::Deny => return AclDecision::Deny,
                    Verdict::Error => return AclDecision::Error,
                    Verdict::Defer => {}
                }
            }
        }
        if self.file_or_dynamic_allows(publisher, topic, access) {
            AclDecision::Allow
        } else {
            AclDecision::Deny
        }
    }

    pub(super) fn retained_source(
        self,
        config: &BrokerConfig,
        message: &Message,
        request: Option<&mut dyn FnMut(VerdictRequest)>,
    ) -> AclDecision {
        if !config.check_retain_source || message.source.id.is_empty() {
            AclDecision::Allow
        } else {
            self.check(
                &message.source,
                &message.topic,
                Access::Write,
                true,
                request,
            )
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum PendingCheck {
    Allowed,
    Read,
    RetainedRead,
    RetainedSource,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PendingDelivery {
    pub(super) packet: Delivery,
    pub(super) check: PendingCheck,
}

impl PendingDelivery {
    fn check(
        &mut self,
        acl: Acls<'_>,
        publisher: &Publisher,
        config: &BrokerConfig,
    ) -> AclDecision {
        let message = &self.packet.message;
        match self.check {
            PendingCheck::Allowed => AclDecision::Allow,
            PendingCheck::Read => acl.check(publisher, &message.topic, Access::Read, false, None),
            PendingCheck::RetainedRead => {
                let decision = acl.check(publisher, &message.topic, Access::Read, false, None);
                if decision != AclDecision::Allow {
                    return decision;
                }
                self.check = PendingCheck::RetainedSource;
                acl.retained_source(config, message, None)
            }
            PendingCheck::RetainedSource => acl.retained_source(config, message, None),
        }
    }

    pub(super) fn needed(
        &self,
        acl: Acls<'_>,
        session: &Session,
        config: &BrokerConfig,
    ) -> Vec<VerdictKey> {
        let message = &self.packet.message;
        let decision = if message.expired(acl.context.now) {
            AclDecision::Deny
        } else {
            match self.check {
                PendingCheck::Allowed => AclDecision::Allow,
                PendingCheck::Read => acl.session_check(session, &message.topic, Access::Read),
                PendingCheck::RetainedRead => {
                    match acl.session_check(session, &message.topic, Access::Read) {
                        AclDecision::Allow => acl.retained_source(config, message, None),
                        decision => decision,
                    }
                }
                PendingCheck::RetainedSource => acl.retained_source(config, message, None),
            }
        };
        needed(decision)
    }
}

fn needed(decision: AclDecision) -> Vec<VerdictKey> {
    match decision {
        AclDecision::Missing(key) => vec![key],
        _ => Vec::new(),
    }
}

/// A known head stopped at an exact external cache miss. Until that gate
/// changes it cannot reach file/dynamic policy or any later delivery.
#[derive(Debug)]
struct PendingGate {
    key: VerdictKey,
    target: VerdictTarget,
    expires: Option<Duration>,
}

// None in the last slot is a range sentinel, never an entry.
type PendingWaiter = (VerdictKey, VerdictTarget, Option<Arc<str>>);

#[derive(Debug, Default)]
pub(super) struct PendingSessions {
    sessions: BTreeMap<Arc<str>, Option<PendingGate>>,
    keys: BTreeSet<PendingWaiter>,
    deadlines: BTreeSet<(Duration, Arc<str>)>,
    dirty: BTreeSet<Arc<str>>,
    plugins: BTreeMap<u32, std::sync::Weak<dyn ExternalSecurity>>,
}

impl PendingSessions {
    fn plugins_changed(&self, plugins: &BTreeMap<u32, Arc<dyn ExternalSecurity>>) -> bool {
        self.plugins.len() != plugins.len()
            || self
                .plugins
                .iter()
                .zip(plugins)
                .any(|((&id, old), (&live_id, live))| {
                    id != live_id || !std::ptr::addr_eq(old.as_ptr(), Arc::as_ptr(live))
                })
    }

    fn remember_plugins(&mut self, plugins: &BTreeMap<u32, Arc<dyn ExternalSecurity>>) {
        self.plugins = plugins
            .iter()
            .map(|(&id, plugin)| (id, Arc::downgrade(plugin)))
            .collect();
    }

    pub(super) fn park(
        &mut self,
        session: &Session,
        message: &Message,
        key: VerdictKey,
        cache: &VerdictCache,
        plugins: &ExternalPlugins,
    ) {
        let plugins = plugins.0.read().unwrap();
        if self.sessions.is_empty() {
            self.remember_plugins(&plugins);
        }
        // A replacement can be installed, park this head, then be swapped
        // back before a completion observes it. Only index gates observed
        // under the remembered registration.
        let same_plugin = self
            .plugins
            .get(&key.plugin)
            .zip(plugins.get(&key.plugin))
            .is_some_and(|(old, live)| std::ptr::addr_eq(old.as_ptr(), Arc::as_ptr(live)));
        drop(plugins);
        // This check may have used a later timestamp than the next log
        // entry. A resident but unusable cache entry can become usable again.
        if !same_plugin || cache.entries.contains_key(&key) {
            self.invalidate(&session.publisher.id);
        } else {
            self.index(
                &session.publisher.id,
                VerdictTarget::Session(session.owner),
                message,
                key,
            );
        }
    }

    fn index(&mut self, id: &Arc<str>, target: VerdictTarget, message: &Message, key: VerdictKey) {
        // Message::expired includes the MQTT expiry second.
        let mqtt = message
            .expires
            .and_then(|at| Duration::from_secs(at.as_secs()).checked_add(Duration::from_secs(1)));
        let expires = mqtt.into_iter().chain(message.broker_expires).min();
        if let Some(Some(gate)) = self.sessions.get(id)
            && gate.key == key
            && gate.target == target
            && gate.expires == expires
        {
            return;
        }
        self.remove(id);
        if let Some(at) = expires {
            self.deadlines.insert((at, id.clone()));
        }
        self.keys.insert((key.clone(), target, Some(id.clone())));
        self.sessions.insert(
            id.clone(),
            Some(PendingGate {
                key,
                target,
                expires,
            }),
        );
    }

    pub(super) fn remove(&mut self, id: &str) {
        self.dirty.remove(id);
        let Some((id, Some(gate))) = self.sessions.remove_entry(id) else {
            return;
        };
        self.keys.remove(&(gate.key, gate.target, Some(id.clone())));
        if let Some(at) = gate.expires {
            self.deadlines.remove(&(at, id));
        }
    }

    pub(super) fn invalidate(&mut self, id: &Arc<str>) {
        self.remove(id);
        self.sessions.insert(id.clone(), None);
        self.dirty.insert(id.clone());
    }

    fn waiting_on<'a>(
        keys: &'a BTreeSet<PendingWaiter>,
        key: &'a VerdictKey,
        target: Option<VerdictTarget>,
    ) -> impl Iterator<Item = &'a Arc<str>> {
        let first = target.unwrap_or(VerdictTarget::Session(None));
        keys.range((key.clone(), first, None)..)
            .take_while(move |(waiting, destination, _)| {
                waiting == key && target.is_none_or(|target| target == *destination)
            })
            .map(|(_, _, id)| id.as_ref().unwrap())
    }

    pub(super) fn cache_updated(&mut self, verdicts: &[ResolvedVerdict], now: Duration) {
        if self.keys.is_empty() {
            return;
        }
        for group in verdicts.chunk_by(|a, b| a.key == b.key) {
            if group
                .iter()
                .any(|verdict| !verdict.single_use() && now <= verdict.expires)
            {
                self.dirty
                    .extend(Self::waiting_on(&self.keys, &group[0].key, None).cloned());
            }
        }
    }

    fn expired(&self, now: Duration) -> impl Iterator<Item = &Arc<str>> {
        self.deadlines
            .iter()
            .take_while(move |(at, _)| *at <= now)
            .map(|(_, id)| id)
    }

    fn candidates(
        &mut self,
        plugins: &ExternalPlugins,
        now: Duration,
        target: VerdictTarget,
        verdicts: &[ResolvedVerdict],
    ) -> BTreeSet<Arc<str>> {
        if self.sessions.is_empty() {
            return BTreeSet::new();
        }
        let plugins = plugins.0.read().unwrap();
        if self.plugins_changed(&plugins) {
            self.remember_plugins(&plugins);
            self.dirty.clear();
            return self.sessions.keys().cloned().collect();
        }
        drop(plugins);
        let mut ids = std::mem::take(&mut self.dirty);
        ids.extend(self.expired(now).cloned());
        for group in verdicts.chunk_by(|a, b| a.key == b.key) {
            // Reusable pins reach every destination, even after their cache
            // deadline. Single-use pins and errors stay with the requester.
            let destination =
                (!group.iter().any(|verdict| !verdict.single_use())).then_some(target);
            ids.extend(Self::waiting_on(&self.keys, &group[0].key, destination).cloned());
        }
        ids
    }
}

impl State {
    pub(crate) fn external_plugins(&self) -> &ExternalPlugins {
        &self.external_plugins
    }

    pub(super) fn acl_at<'a>(&'a self, context: VerdictContext<'a>) -> Acls<'a> {
        Acls::new(
            &self.acls,
            self.dynamic_security.as_ref(),
            &self.external_plugins,
            &self.verdicts,
            self.iot.as_deref().zip(self.config.iot.as_ref()),
            self.iot_authorizers.as_deref(),
            context,
        )
    }

    pub(crate) fn write_verdicts(
        &self,
        lease: &Lease,
        topic: &str,
        payload_len: usize,
        now: Duration,
    ) -> Vec<VerdictRequest> {
        let Some(session) = self.claimed_session(lease) else {
            return Vec::new();
        };
        let mut requests = Vec::new();
        if session.publisher.external.is_some()
            && session.internal_bridge.is_none()
            && !publish_oversize(&self.config, payload_len)
        {
            self.acl_at(VerdictContext::new(now)).check(
                &session.publisher,
                topic,
                Access::Write,
                false,
                Some(&mut |check| requests.push(check)),
            );
        }
        requests
    }

    pub(crate) fn subscribe_check(
        &self,
        lease: &Lease,
        check: SubscribeCheck<'_>,
        now: Duration,
        pin: Option<&ResolvedVerdict>,
    ) -> CheckStep {
        let Some(session) = self.claimed_session(lease) else {
            return CheckStep::Done(Verdict::Error);
        };
        let pins = PinnedVerdicts::new(pin.map_or(&[], std::slice::from_ref));
        let acl = self.acl_at(VerdictContext::new(now).with_pins(&pins, true));
        let mut request = None;
        let mut record = |r| request = Some(r);
        let decision = match check {
            SubscribeCheck::Filter(filter) => {
                if !split_filter(filter)
                    .is_some_and(|(_, path)| validate_topic_filter(path).is_ok())
                {
                    return CheckStep::Done(Verdict::Error);
                }
                if session.internal_bridge.is_some() {
                    AclDecision::Allow
                } else {
                    acl.check(
                        &session.publisher,
                        filter,
                        Access::Subscribe,
                        false,
                        Some(&mut record),
                    )
                }
            }
            SubscribeCheck::Read(topic) => {
                if self.retained.get(topic).is_none() {
                    return CheckStep::Done(Verdict::Deny);
                }
                if session.internal_bridge.is_some() {
                    AclDecision::Allow
                } else {
                    acl.check(
                        &session.publisher,
                        topic,
                        Access::Read,
                        false,
                        Some(&mut record),
                    )
                }
            }
            SubscribeCheck::Source(topic) => {
                let Some(message) = self.retained.get(topic) else {
                    return CheckStep::Done(Verdict::Allow);
                };
                acl.retained_source(&self.config, message, Some(&mut record))
            }
        };
        if let Some(request) = request {
            return CheckStep::Query(request);
        }
        CheckStep::Done(match decision {
            AclDecision::Allow => Verdict::Allow,
            AclDecision::Deny => Verdict::Deny,
            AclDecision::Error => Verdict::Error,
            AclDecision::Missing(_) => unreachable!("missing checks are recorded"),
        })
    }

    // Keep only topic names across database awaits, not retained payloads.
    // Apply still checks the live tree, parking unforeseen deliveries.
    pub(crate) fn retained_check_topics(
        &self,
        lease: &Lease,
        entry: &SubscriptionRequest,
        already_granted: bool,
        now: Duration,
        dollar_root: bool,
    ) -> Vec<Box<str>> {
        let mut topics = Vec::new();
        let Some(session) = self.claimed_session(lease) else {
            return topics;
        };
        let Some((None, path)) = split_filter(&entry.filter) else {
            return topics;
        };
        if entry.retain_handling != 0
            && !(entry.retain_handling == 1
                && !already_granted
                && !session.filters.contains_key(entry.filter.as_str()))
        {
            return topics;
        }
        let read = session.publisher.external.is_some() && session.internal_bridge.is_none();
        let source = self.config.check_retain_source;
        if read || source {
            self.retained.inspect(
                path,
                now,
                dollar_root,
                self.config.retain_max_age,
                |source| self.sessions.contains_key(source),
                |message| {
                    if read || source && message.source.external.is_some() {
                        topics.push(message.topic.clone());
                    }
                    true
                },
            );
        }
        topics
    }

    pub(crate) fn claim_verdicts(&self, claim: &Claim, now: Duration) -> Vec<VerdictRequest> {
        if claim.clean_start
            || claim.internal_bridge.is_some()
            || claim.publisher.external.is_none()
        {
            return Vec::new();
        }
        let Some(previous) = self
            .sessions
            .get(&claim.publisher.id)
            .filter(|session| session.persistent() && session.expires.is_none_or(|at| at > now))
        else {
            return Vec::new();
        };
        let acl = self.acl_at(VerdictContext::new(now));
        let mut requests = Vec::new();
        if let Some(inbox) = &previous.inbox {
            inbox.visit_acl_topics(now, |topic, writing| {
                acl.check(
                    &claim.publisher,
                    topic,
                    inbox_access(writing),
                    false,
                    Some(&mut |request| requests.push(request)),
                );
            });
        }
        requests
    }

    pub(super) fn expire_parked_wills(&mut self, now: Duration, effects: &mut Vec<Effect>) {
        let advance = self
            .pending_wills
            .front()
            .is_some_and(|will| will.expired(now));
        self.pending_wills.retain_mut(|will| {
            // Legacy Raft snapshots did not record when the Will first awaited a verdict.
            will.published_at.get_or_insert(now);
            !will.expired(now)
        });
        trim_queue(&mut self.pending_wills);
        self.pending_will_expiry = self.pending_wills.iter().map(PendingWill::deadline).min();
        if advance && let Some(next) = self.pending_wills.front() {
            effects.push(Effect::NeedVerdicts {
                target: VerdictTarget::Will,
                keys: needed(next.check(self.acl_at(VerdictContext::new(now)))),
            });
        }
    }

    pub(crate) fn visit_pending_verdicts(
        &self,
        now: Duration,
        after: Option<&str>,
        budget: usize,
        mut visit: impl FnMut(VerdictTarget, Vec<VerdictKey>),
    ) -> Option<Arc<str>> {
        use std::ops::Bound::{Excluded, Unbounded};

        let acl = self.acl_at(VerdictContext::new(now));
        let will = self.pending_wills.front();
        let mut sessions = self
            .pending_sessions
            .sessions
            .range::<str, _>((after.map_or(Unbounded, Excluded), Unbounded));
        let mut cursor = None;
        for (id, _) in sessions.by_ref().take(budget - usize::from(will.is_some())) {
            let session = &self.sessions[id];
            let pending = session.pending.front().unwrap();
            visit(
                VerdictTarget::Session(session.owner),
                pending.needed(acl, session, &self.config),
            );
            cursor = Some(id);
        }
        if let Some(will) = will {
            visit(VerdictTarget::Will, needed(will.check(acl)));
        }
        sessions.next().and(cursor).cloned()
    }

    #[cfg(test)]
    pub(crate) fn pending_verdicts(&self, now: Duration) -> Vec<(VerdictTarget, Vec<VerdictKey>)> {
        let mut requests = Vec::new();
        self.visit_pending_verdicts(now, None, usize::MAX, |target, keys| {
            requests.push((target, keys));
        });
        requests
    }

    pub(crate) fn has_pending_request(
        &self,
        now: Duration,
        target: VerdictTarget,
        keys: &[VerdictKey],
    ) -> bool {
        if keys.len() > 1 {
            return false;
        }
        let acl = self.acl_at(VerdictContext::new(now));
        let VerdictTarget::Session(owner) = target else {
            return self
                .pending_wills
                .front()
                .is_some_and(|will| needed(will.check(acl)) == keys);
        };
        let pending = &self.pending_sessions;
        let matches = |id: &Arc<str>| {
            let session = &self.sessions[id];
            session.owner == owner
                && session
                    .pending
                    .front()
                    .unwrap()
                    .needed(acl, session, &self.config)
                    == keys
        };
        if pending.sessions.is_empty() {
            return false;
        }
        let plugins_changed = pending.plugins_changed(&self.external_plugins.0.read().unwrap());
        if plugins_changed {
            return pending.sessions.keys().any(matches);
        }
        pending.dirty.iter().any(matches)
            || match keys {
                [] => pending
                    .expired(now)
                    .any(|id| self.sessions[id].owner == owner),
                [key] => PendingSessions::waiting_on(&pending.keys, key, Some(target)).any(|id| {
                    !pending.dirty.contains(id)
                        && pending.sessions[id]
                            .as_ref()
                            .unwrap()
                            .expires
                            .is_none_or(|at| at > now)
                }),
                _ => unreachable!(),
            }
    }

    pub(super) fn cache_verdicts(&mut self, verdicts: &[ResolvedVerdict], now: Duration) {
        self.pending_sessions.cache_updated(verdicts, now);
        self.verdicts.insert(verdicts, now);
    }

    pub(super) fn request_pending(&self, id: &str, now: Duration, effects: &mut Vec<Effect>) {
        let session = &self.sessions[id];
        if let Some(pending) = session.pending.front() {
            effects.push(Effect::NeedVerdicts {
                target: VerdictTarget::Session(session.owner),
                keys: pending.needed(self.acl_at(VerdictContext::new(now)), session, &self.config),
            });
        }
    }

    pub(super) fn resolve_verdicts(
        &mut self,
        now: Duration,
        target: VerdictTarget,
        verdicts: &[ResolvedVerdict],
        effects: &mut Vec<Effect>,
    ) {
        self.verdicts.expire(now);
        self.verdicts.insert(verdicts, now);
        let pinned = PinnedVerdicts::new(verdicts);
        let context = VerdictContext::new(now);
        let candidates =
            self.pending_sessions
                .candidates(&self.external_plugins, now, target, verdicts);
        // The candidate union is ordered by client ID, like the old full
        // walk: shared keys can consume a single-use pin only once.
        'sessions: for id in candidates {
            let session = self.sessions.get_mut(&id).unwrap();
            let destination = VerdictTarget::Session(session.owner);
            let acl = Acls::new(
                &self.acls,
                self.dynamic_security.as_ref(),
                &self.external_plugins,
                &self.verdicts,
                self.iot.as_deref().zip(self.config.iot.as_ref()),
                self.iot_authorizers.as_deref(),
                context.with_pins(&pinned, target == destination),
            );
            let mut advanced = false;
            while let Some(pending) = session.pending.front_mut() {
                let previous = pending.check;
                let decision = if pending.packet.message.expired(now) {
                    AclDecision::Deny
                } else {
                    pending.check(acl, &session.publisher, &self.config)
                };
                if let AclDecision::Missing(key) = decision {
                    if advanced
                        || previous != pending.check
                        || target == destination && pinned.consumed(&key)
                    {
                        effects.push(Effect::NeedVerdicts {
                            target: destination,
                            keys: vec![key.clone()],
                        });
                    }
                    if session.internal_bridge.is_some()
                        && matches!(
                            pending.check,
                            PendingCheck::Read | PendingCheck::RetainedRead
                        )
                    {
                        // A bridge can inherit an old read gate on takeover.
                        // Retry planning bypasses its read ACL, but apply does not.
                        self.pending_sessions.invalidate(&id);
                    } else {
                        self.pending_sessions
                            .index(&id, destination, &pending.packet.message, key);
                    }
                    trim_queue(&mut session.pending);
                    if advanced {
                        self.queue_expiry.update(session);
                    }
                    continue 'sessions;
                }
                let pending = session.pop_pending();
                advanced = true;
                if decision == AclDecision::Allow {
                    deliver(
                        session,
                        pending.packet,
                        &self.config,
                        effects,
                        &mut self.sys_counters,
                        &mut self.persistence_changes,
                        !self.storage_pressure.is_empty(),
                    );
                }
            }
            trim_queue(&mut session.pending);
            self.queue_expiry.update(session);
            self.pending_sessions.remove(&id);
        }
        let mut advanced = false;
        while let Some(will) = self.pending_wills.front() {
            let decision =
                will.check(self.acl_at(context.with_pins(&pinned, target == VerdictTarget::Will)));
            if let AclDecision::Missing(key) = decision {
                if advanced || target == VerdictTarget::Will && pinned.consumed(&key) {
                    effects.push(Effect::NeedVerdicts {
                        target: VerdictTarget::Will,
                        keys: vec![key],
                    });
                }
                break;
            }
            let will = self.pending_wills.pop_front().unwrap();
            advanced = true;
            if decision == AclDecision::Allow {
                self.publish_with_verdicts(
                    will.into_message(now),
                    context.with_pins(&pinned, false),
                    effects,
                );
            }
        }
        trim_queue(&mut self.pending_wills);
        if self.pending_wills.is_empty() {
            self.pending_will_expiry = None;
        }
    }
}

pub(super) fn inbox_access(writing: bool) -> Access {
    if writing { Access::Write } else { Access::Read }
}

#[cfg(test)]
mod tests;
