use std::collections::BTreeSet;

use mqx_auth::external::{AclAccess, AclIdentity, Authorization, ExternalSecurity, Verdict};
use tokio::task::JoinSet;

use super::*;
use crate::state::{CheckStep, ExternalPlugins, SubscribeCheck, VerdictRequest};

type Request = (VerdictTarget, Arc<[VerdictKey]>);

const VERDICT_BACKLOG: usize = 256;

struct SubscribePreflight<'a> {
    broker: &'a Broker,
    lease: &'a Lease,
    plugins: ExternalPlugins,
    now: Duration,
    verdicts: Vec<ResolvedVerdict>,
    reusable: BTreeMap<VerdictKey, usize>,
}

impl SubscribePreflight<'_> {
    async fn allowed(&mut self, gate: SubscribeCheck<'_>) -> Result<bool, ()> {
        let mut pin = None;
        loop {
            let step = self.broker.read_state(|state| {
                state.subscribe_check(
                    self.lease,
                    gate,
                    self.now,
                    pin.map(|i: usize| &self.verdicts[i]),
                )
            });
            let decision = match step {
                CheckStep::Done(v) => v,
                CheckStep::Query(request) => {
                    let key = match &request {
                        VerdictRequest::Missing(key) => key,
                        VerdictRequest::Cached(value) => &value.key,
                    };
                    let index = if let Some(&index) = self.reusable.get(key) {
                        index
                    } else {
                        let value = match request {
                            VerdictRequest::Missing(key) => {
                                check(&self.plugins, &key, self.broker.now()).await
                            }
                            VerdictRequest::Cached(value) => value,
                        };
                        let i = self.verdicts.len();
                        if value.verdict != Verdict::Error && !value.expires.is_zero() {
                            self.reusable.insert(value.key.clone(), i);
                        }
                        self.verdicts.push(value);
                        i
                    };
                    // Only Defer needs another local decision (file/dynamic ACL).
                    pin = Some(index);
                    self.verdicts[index].verdict
                }
            };
            match decision {
                Verdict::Allow => return Ok(true),
                Verdict::Deny => return Ok(false),
                Verdict::Error => return Err(()),
                Verdict::Defer => {}
            }
        }
    }
}

pub(super) struct Resolver {
    send: mpsc::Sender<Request>,
    active: BTreeMap<VerdictTarget, BTreeMap<Arc<[VerdictKey]>, bool>>,
    saturated: bool,
    cursor: Option<Arc<str>>,
}

impl Resolver {
    fn request(&mut self, target: VerdictTarget, mut keys: Vec<VerdictKey>) {
        keys.sort_unstable();
        keys.dedup();
        if let Some(dirty) = self
            .active
            .get_mut(&target)
            .and_then(|active| active.get_mut(keys.as_slice()))
        {
            // A fresh request can race the apply that completed this check.
            // Look again after it commits, not while the same check is running.
            *dirty = true;
        } else {
            match self.send.try_reserve() {
                Ok(permit) => {
                    let keys: Arc<[_]> = keys.into();
                    permit.send((target, keys.clone()));
                    self.active.entry(target).or_default().insert(keys, false);
                }
                Err(mpsc::error::TrySendError::Full(_)) => self.saturated = true,
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
    }

    fn finish(&mut self, target: VerdictTarget, keys: &[VerdictKey]) -> bool {
        let Some(active) = self.active.get_mut(&target) else {
            return false;
        };
        let dirty = active.remove(keys).unwrap_or(false);
        if active.is_empty() {
            self.active.remove(&target);
        }
        dirty
    }

    pub(super) fn redrive(
        &mut self,
        state: &State,
        now: Duration,
        eligible: impl Fn(VerdictTarget) -> bool,
    ) {
        let capacity = self.send.capacity();
        if capacity < VERDICT_BACKLOG / 2 {
            return;
        }
        let after = self.cursor.take();
        if after.is_none() {
            self.saturated = false;
        }
        // Scan at most one ready batch and resume after the last client.
        // Repeatedly starting at the smallest ID starves later clients under load.
        self.cursor =
            state.visit_pending_verdicts(now, after.as_deref(), capacity, |target, keys| {
                if eligible(target) {
                    self.request(target, keys);
                }
            });
    }
}

impl Broker {
    pub(super) fn install_external(&self, handle: &SecurityHandle) {
        if let Some((id, plugin)) = &handle.3 {
            self.read_state(|state| state.external_plugins().insert(*id, plugin.clone()));
            self.start_verdict_resolver();
        }
    }

    pub(super) fn start_verdict_resolver(&self) {
        if self.0.external_enabled.load(Ordering::Acquire) {
            return;
        }
        let plugins = self.read_state(|state| state.external_plugins().clone());
        let mut runtime = self.0.runtime.lock().unwrap();
        if runtime.verdict_resolver.is_none() {
            let (tx, rx) = mpsc::channel(VERDICT_BACKLOG);
            runtime.verdict_resolver = Some(Resolver {
                send: tx,
                active: BTreeMap::new(),
                saturated: false,
                cursor: None,
            });
            self.0.external_enabled.store(true, Ordering::Release);
            tokio::spawn(run(
                Arc::downgrade(&self.0),
                plugins,
                rx,
                self.0.shutdown.subscribe(),
            ));
        }
    }

    pub(super) async fn resolve_operation(
        &self,
        lease: &Lease,
        operation: &Operation,
    ) -> Vec<ResolvedVerdict> {
        if !self.0.external_enabled.load(Ordering::Acquire) {
            return Vec::new();
        }
        let (filters, subscribed_at) = match operation {
            Operation::Receive(p)
            | Operation::ReceiveAdmitted(p)
            | Operation::ReceiveBirth { publication: p, .. }
            | Operation::IotReceive(p, ..) => {
                return self.resolve_write(lease, p).await;
            }
            Operation::Subscribe(filters, at) => (filters, *at),
            _ => return Vec::new(),
        };
        let mut plan = SubscribePreflight {
            broker: self,
            lease,
            plugins: self.read_state(|state| state.external_plugins().clone()),
            now: self.now(),
            verdicts: Vec::new(),
            reusable: BTreeMap::new(),
        };
        let mut granted = BTreeSet::new();
        'filters: for filter in filters {
            match plan.allowed(SubscribeCheck::Filter(&filter.filter)).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(()) => break,
            }
            let previous = filters.len() > 1 && !granted.insert(filter.filter.as_str());
            let topics = self.read_state(|state| {
                state.retained_check_topics(lease, filter, previous, subscribed_at)
            });
            for topic in topics {
                match plan.allowed(SubscribeCheck::Read(&topic)).await {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(()) => break 'filters,
                }
                if plan.allowed(SubscribeCheck::Source(&topic)).await.is_err() {
                    break 'filters;
                }
            }
        }
        plan.verdicts
    }

    pub(super) async fn resolve_claim(
        &self,
        claim: &Claim,
    ) -> Result<Vec<ResolvedVerdict>, ClusterError> {
        if claim.clean_start
            || claim.internal_bridge.is_some()
            || claim.publisher.external.is_none()
            || !self.0.external_enabled.load(Ordering::Acquire)
        {
            return Ok(Vec::new());
        }
        if let Log::Replicated(log) = &self.0.log {
            let requests = log.cluster.resume_acl(claim.publisher.clone()).await?;
            let plugins = self.read_state(|state| state.external_plugins().clone());
            return Ok(self.resolve_planned(plugins, requests).await);
        }
        Ok(self
            .resolve_requests(|state, now| state.claim_verdicts(&claim.publisher, now))
            .await)
    }

    pub(super) async fn resolve_write(
        &self,
        lease: &Lease,
        publication: &Publication,
    ) -> Vec<ResolvedVerdict> {
        self.resolve_requests(|state, now| {
            state.write_verdicts(
                lease,
                &publication.packet.topic,
                publication.packet.payload.len(),
                now,
            )
        })
        .await
    }

    async fn resolve_requests(
        &self,
        plan: impl FnOnce(&State, Duration) -> Vec<VerdictRequest>,
    ) -> Vec<ResolvedVerdict> {
        if !self.0.external_enabled.load(Ordering::Acquire) {
            return Vec::new();
        }
        let now = self.now();
        let (plugins, requests) =
            self.read_state(|state| (state.external_plugins().clone(), plan(state, now)));
        self.resolve_planned(plugins, requests).await
    }

    async fn resolve_planned(
        &self,
        plugins: ExternalPlugins,
        requests: Vec<VerdictRequest>,
    ) -> Vec<ResolvedVerdict> {
        let mut verdicts = Vec::with_capacity(requests.len());
        let mut reusable = BTreeSet::new();
        for request in &requests {
            let key = match request {
                VerdictRequest::Cached(value) => &value.key,
                VerdictRequest::Missing(key) => key,
            };
            if reusable.contains(key) {
                continue;
            }
            let verdict = match request {
                VerdictRequest::Cached(value) => value.clone(),
                VerdictRequest::Missing(key) => check(&plugins, key, self.now()).await,
            };
            if requests.len() > 1 && verdict.verdict != Verdict::Error && !verdict.expires.is_zero()
            {
                reusable.insert(key);
            }
            verdicts.push(verdict);
        }
        verdicts
    }

    pub(super) fn redrive_verdicts(&self) {
        let Log::Replicated(log) = &self.0.log else {
            return;
        };
        log.cluster.read(|machine| {
            let Some(now) = log.clock_now() else { return };
            if let Some(resolver) = &mut self.0.runtime.lock().unwrap().verdict_resolver {
                resolver.redrive(&machine.state, now, |target| responsible(&self.0, target));
            }
        });
    }

    fn finish_verdict_request(&self, target: VerdictTarget, finished: &[VerdictKey]) {
        let dirty = {
            let mut runtime = self.0.runtime.lock().unwrap();
            let Runtime {
                local,
                verdict_resolver,
                ..
            } = &mut *runtime;
            let resolver = verdict_resolver.as_mut().unwrap();
            let dirty = resolver.finish(target, finished);
            if let Some(local) = local
                && (resolver.saturated || resolver.cursor.is_some())
            {
                // Full queues drop only work notifications, never parked
                // state. Resume scanning when completed work frees capacity.
                resolver.redrive(&local.state, self.now(), |_| true);
            }
            dirty
        };
        if !dirty || !responsible(&self.0, target) {
            return;
        }
        let retry = |state: &State| state.has_pending_request(self.now(), target, finished);
        match &self.0.log {
            Log::Local { .. } => {
                let mut runtime = self.0.runtime.lock().unwrap();
                if retry(&runtime.local.as_ref().unwrap().state) {
                    runtime
                        .verdict_resolver
                        .as_mut()
                        .unwrap()
                        .request(target, finished.to_vec());
                }
            }
            Log::Replicated(log) => log.cluster.read(|machine| {
                if retry(&machine.state) {
                    self.0
                        .runtime
                        .lock()
                        .unwrap()
                        .verdict_resolver
                        .as_mut()
                        .unwrap()
                        .request(target, finished.to_vec());
                }
            }),
        }
    }
}

impl Runtime {
    pub(super) fn request_verdicts(
        &mut self,
        here: Owner,
        target: VerdictTarget,
        keys: Vec<VerdictKey>,
    ) {
        // No I/O or waits under the apply lock. The resolver handles leadership
        // changes and local work; maintenance re-drives missed cluster effects.
        if target.owner().is_none_or(|owner| owner == here)
            && let Some(resolver) = &mut self.verdict_resolver
        {
            resolver.request(target, keys);
        }
    }
}

fn responsible(inner: &Inner, target: VerdictTarget) -> bool {
    match &inner.log {
        Log::Local { .. } => true,
        Log::Replicated(log) => {
            // Membership samples can predate a client's claim. Only an
            // ordered disconnect or node loss makes its session ownerless.
            log.clock_anchor().is_some()
                && match target.owner() {
                    Some(owner) => owner == log.owner,
                    None => log.cluster.coordinator() == Some(log.owner.node),
                }
        }
    }
}

pub(super) async fn authorize(
    plugin: &dyn ExternalSecurity,
    identity: &AclIdentity,
    topic: &str,
    access: AclAccess,
) -> Authorization {
    tokio::time::timeout(
        crate::EXTERNAL_CALLBACK_TIMEOUT,
        plugin.authorize(identity, topic, access),
    )
    .await
    .unwrap_or(Authorization {
        verdict: Verdict::Error,
        reuse_for: Duration::ZERO,
    })
}

async fn check(plugins: &ExternalPlugins, key: &VerdictKey, started: Duration) -> ResolvedVerdict {
    let (verdict, expires) = if let Some(plugin) = plugins.get(key.plugin) {
        let result = authorize(plugin.as_ref(), &key.identity, &key.topic, key.access).await;
        let expires = if result.reuse_for.is_zero() {
            Duration::ZERO
        } else {
            started.saturating_add(result.reuse_for)
        };
        (result.verdict, expires)
    } else {
        (Verdict::Error, started)
    };
    ResolvedVerdict {
        key: key.clone(),
        verdict,
        expires,
    }
}

async fn run(
    inner: Weak<Inner>,
    plugins: ExternalPlugins,
    mut requests: mpsc::Receiver<Request>,
    mut shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    const CONCURRENCY: usize = 32;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            Some(completed) = tasks.join_next(), if !tasks.is_empty() => {
                let (target, keys): Request = completed.expect("ACL resolver task panicked");
                let Some(node) = inner.upgrade() else { return; };
                Broker(node).finish_verdict_request(target, &keys);
            }
            request = requests.recv(), if tasks.len() < CONCURRENCY => {
                let (Some((target, keys)), Some(node)) = (request, inner.upgrade()) else { return; };
                if !responsible(&node, target) {
                    // A new leader or owner may now be responsible; its
                    // maintenance tick will re-drive the parked state.
                    node.runtime.lock().unwrap().verdict_resolver.as_mut().unwrap().finish(target, &keys);
                    continue;
                }
                let plugins = plugins.clone();
                let inner = inner.clone();
                tasks.spawn(async move {
                    // A lower-ID broker might have registered since our last
                    // heartbeat. Check before contacting the offline ACL backend.
                    if target.owner().is_none()
                        && let Log::Replicated(log) = &node.log
                        && !matches!(log.cluster.confirm_coordinator().await, Ok(true))
                    {
                        return (target, keys);
                    }
                    drop(node);
                    let now = || inner.upgrade().map(|node| Broker(node).now());
                    let mut verdicts = Vec::with_capacity(keys.len());
                    for key in &*keys {
                        let Some(now) = now() else { break };
                        verdicts.push(check(&plugins, key, now).await);
                    }
                    if let Some(inner) = inner.upgrade()
                        && let Err(error) = {
                            let broker = Broker(inner);
                            broker.submit(Command::ResolveVerdicts { now: broker.now(), target, verdicts }).await
                        }
                    {
                        tracing::debug!(%error, "could not commit external ACL verdicts");
                    }
                    (target, keys)
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mqx_auth::external::{
        AclAccess, AclIdentity, Authorization, BoxFuture, ExternalSecurity, Subject,
    };
    use mqx_codec::Publish;
    use std::sync::atomic::AtomicUsize;

    use crate::{inbox::Publisher, state::SubscriptionRequest};

    use super::*;

    #[derive(Default)]
    struct Acl {
        block_auth: bool,
        block_read: bool,
        reading: Arc<Notify>,
        reads: AtomicUsize,
        reuse_for: Duration,
        stop_on: Option<&'static str>,
        calls: Option<Mutex<Vec<(String, AclAccess)>>>,
    }

    impl ExternalSecurity for Acl {
        fn deny_special_chars(&self) -> bool {
            true
        }

        fn authenticate<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
            _: Option<&'a [u8]>,
        ) -> BoxFuture<'a, Verdict> {
            if self.block_auth {
                Box::pin(std::future::pending())
            } else {
                Box::pin(async { Verdict::Allow })
            }
        }

        fn acl_identity(&self, _: Subject<'_>) -> Option<AclIdentity> {
            Some(AclIdentity {
                client_id: None,
                username: None,
            })
        }

        fn authorize<'a>(
            &'a self,
            _: &'a AclIdentity,
            topic: &'a str,
            access: AclAccess,
        ) -> BoxFuture<'a, Authorization> {
            Box::pin(async move {
                if let Some(calls) = &self.calls {
                    calls.lock().unwrap().push((topic.to_owned(), access));
                }
                if access == AclAccess::Read {
                    self.reads.fetch_add(1, Ordering::Relaxed);
                }
                if access == AclAccess::Read && self.block_read {
                    self.reading.notify_one();
                    std::future::pending().await
                } else {
                    Authorization {
                        verdict: if self.stop_on == Some(topic) {
                            Verdict::Error
                        } else {
                            Verdict::Allow
                        },
                        reuse_for: self.reuse_for,
                    }
                }
            })
        }
    }

    fn claim(id: &str, bound: bool) -> Claim {
        Claim {
            publisher: Publisher {
                id: id.into(),
                username: None,
                security: 0,
                dynamic_security: None,
                external: bound.then_some((0, Default::default())),
                device_target: None,
            },
            clean_start: false,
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
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_external_read_callback_returns_a_noncacheable_error() {
        let plugins = ExternalPlugins::default();
        plugins.insert(
            0,
            Arc::new(Acl {
                block_read: true,
                ..Acl::default()
            }),
        );
        let key = VerdictKey {
            plugin: 0,
            identity: AclIdentity {
                client_id: None,
                username: None,
            },
            topic: "read".into(),
            access: AclAccess::Read,
        };
        let result = tokio::time::timeout(
            crate::EXTERNAL_CALLBACK_TIMEOUT + Duration::from_secs(1),
            check(&plugins, &key, Duration::from_secs(1)),
        )
        .await
        .unwrap();
        assert_eq!(result.verdict, Verdict::Error);
        assert_eq!(result.expires, Duration::ZERO);

        let broker = Broker::new(BrokerConfig::default());
        let security = SecurityHandle::default().with_external(0, plugins.get(0).unwrap());
        assert!(
            !tokio::time::timeout(
                crate::EXTERNAL_CALLBACK_TIMEOUT + Duration::from_secs(1),
                broker.http_read_allowed(&security, None, None, true, "/metrics"),
            )
            .await
            .unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_external_authentication_releases_its_socket() {
        use mqx_codec::{Connect, Packet, ProtocolVersion, encode};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let broker = Broker::new(BrokerConfig::default());
        let security = SecurityHandle::default().with_external(
            0,
            Arc::new(Acl {
                block_auth: true,
                ..Acl::default()
            }),
        );
        let (mut peer, server) = tokio::io::duplex(4096);
        let serving = broker.clone();
        let task = tokio::spawn(async move {
            serving
                .serve(
                    server,
                    crate::ConnectionInfo {
                        listener: Arc::new(crate::ListenerPolicy {
                            security,
                            ..crate::ListenerPolicy::default()
                        }),
                        ..crate::ConnectionInfo::default()
                    },
                )
                .await
        });
        let mut frame = bytes::BytesMut::new();
        encode(
            &Packet::Connect(Connect {
                protocol: ProtocolVersion::V311,
                is_bridge: false,
                clean_session: true,
                keep_alive: 0,
                client_id: "stalled".into(),
                will: None,
                username: None,
                password: None,
            }),
            &mut frame,
        )
        .unwrap();
        peer.write_all(&frame).await.unwrap();
        assert_eq!(
            tokio::time::timeout(
                crate::EXTERNAL_CALLBACK_TIMEOUT + Duration::from_secs(1),
                peer.read_u8()
            )
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::UnexpectedEof,
        );
        task.await.unwrap().unwrap();
        assert_eq!(broker.metrics().connections, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_acl_work_queue_recovers_every_parked_message() {
        let broker = Broker::new(BrokerConfig::default());
        let handle = SecurityHandle::default().with_external(0, Arc::new(Acl::default()));
        let ClaimResult::Accepted(source, false) = broker
            .claim(&SecurityHandle::default(), claim("source", false), None)
            .await
            .unwrap()
        else {
            panic!("source claim");
        };
        let mut sinks = Vec::new();
        // Local state applies synchronously; the resolver has not been polled
        // while this task populates more ready work than its channel can hold.
        for n in 0..VERDICT_BACKLOG + 10 {
            let id = format!("sink-{n}");
            let topic = format!("topic/{n}");
            let ClaimResult::Accepted(sink, false) =
                broker.claim(&handle, claim(&id, true), None).await.unwrap()
            else {
                panic!("sink claim");
            };
            broker
                .act(
                    &sink,
                    Operation::Subscribe(
                        vec![SubscriptionRequest::legacy((
                            topic.clone(),
                            QoS::AtLeastOnce,
                        ))],
                        broker.now(),
                    ),
                )
                .await
                .unwrap();
            broker
                .receive(
                    &source,
                    Publication::legacy(
                        Publish {
                            topic,
                            payload: Bytes::from_static(b"recover"),
                            qos: QoS::AtLeastOnce,
                            packet_id: PacketId::new((n + 1) as u16),
                            dup: false,
                            retain: false,
                        },
                        broker.now(),
                    ),
                    false,
                )
                .await
                .unwrap();
            sinks.push(sink);
        }
        let active = broker
            .0
            .runtime
            .lock()
            .unwrap()
            .verdict_resolver
            .as_ref()
            .unwrap()
            .active
            .values()
            .map(BTreeMap::len)
            .sum::<usize>();
        assert_eq!(active, VERDICT_BACKLOG);
        tokio::time::timeout(Duration::from_secs(1), async {
            for (n, sink) in sinks.into_iter().enumerate() {
                loop {
                    if let Some(Outbound::Publish { delivery, .. }) =
                        broker.next_outbound(&sink).await.unwrap()
                    {
                        assert_eq!(delivery.message.topic.as_ref(), format!("topic/{n}"));
                        break;
                    }
                    sink.ready.notified().await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn retained_sql_checks_stop_at_first_error_before_later_rows_or_filters() {
        let broker = Broker::new(BrokerConfig::default());
        let plugin = Arc::new(Acl {
            stop_on: Some("db/error"),
            calls: Some(Mutex::new(Vec::new())),
            ..Acl::default()
        });
        let handle = SecurityHandle::default().with_external(0, plugin.clone());
        let ClaimResult::Accepted(reader, _) = broker
            .claim(&handle, claim("reader", true), None)
            .await
            .unwrap()
        else {
            panic!("reader claim")
        };
        let ClaimResult::Accepted(writer, _) = broker
            .claim(&SecurityHandle::default(), claim("writer", false), None)
            .await
            .unwrap()
        else {
            panic!("writer claim")
        };
        for topic in ["db/first", "db/error", "db/never"] {
            let packet = Publish {
                topic: topic.into(),
                retain: true,
                qos: QoS::AtMostOnce,
                dup: false,
                packet_id: None,
                payload: Bytes::from_static(b"present"),
            };
            broker
                .act(
                    &writer,
                    Operation::Receive(Publication::legacy(packet, broker.now())),
                )
                .await
                .unwrap();
        }
        let filters =
            ["db/#", "later"].map(|f| SubscriptionRequest::legacy((f.into(), QoS::AtMostOnce)));
        let reply = broker
            .act(&reader, Operation::Subscribe(filters.into(), broker.now()))
            .await
            .unwrap();
        assert_eq!(reply, Reply::RetainedAclError);
        assert_eq!(
            *plugin.calls.as_ref().unwrap().lock().unwrap(),
            [
                ("db/#".into(), AclAccess::Subscribe),
                ("db/first".into(), AclAccess::Read),
                ("db/error".into(), AclAccess::Read),
            ]
        );
    }

    #[tokio::test]
    async fn standalone_resolves_each_single_use_read_for_a_shared_identity() {
        let broker = Broker::new(BrokerConfig::default());
        let plugin = Arc::new(Acl::default());
        let handle = SecurityHandle::default().with_external(0, plugin.clone());
        let mut sinks = Vec::new();
        for id in ["one", "two"] {
            let ClaimResult::Accepted(sink, false) =
                broker.claim(&handle, claim(id, true), None).await.unwrap()
            else {
                panic!("sink claim");
            };
            assert!(matches!(
                broker
                    .act(
                        &sink,
                        Operation::Subscribe(
                            vec![SubscriptionRequest::legacy((
                                "topic".into(),
                                QoS::AtLeastOnce
                            ))],
                            broker.now()
                        )
                    )
                    .await
                    .unwrap(),
                Reply::Subscribed(_)
            ));
            sinks.push(sink);
        }
        let ClaimResult::Accepted(source, false) = broker
            .claim(&SecurityHandle::default(), claim("source", false), None)
            .await
            .unwrap()
        else {
            panic!("source claim");
        };
        broker
            .receive(
                &source,
                Publication::legacy(
                    Publish {
                        topic: "topic".into(),
                        payload: Bytes::from_static(b"single use"),
                        qos: QoS::AtLeastOnce,
                        packet_id: PacketId::new(1),
                        dup: false,
                        retain: false,
                    },
                    broker.now(),
                ),
                false,
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            for sink in sinks {
                loop {
                    if let Some(Outbound::Publish { id, .. }) =
                        broker.next_outbound(&sink).await.unwrap()
                    {
                        assert_eq!(id, PacketId::new(1));
                        break;
                    }
                    sink.ready.notified().await;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(plugin.reads.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn external_resume_checks_offline_topics_without_holding_bodies_before_connect() {
        let db = crate::test_database::Postgres::new();
        let plain = SecurityHandle::default();
        let broker = Broker::shared_database(BrokerConfig::default(), db.config(1), &[])
            .await
            .unwrap();
        let ClaimResult::Accepted(sink, _) = broker
            .claim(&plain, claim("sink", false), None)
            .await
            .unwrap()
        else {
            panic!("sink claim")
        };
        let ClaimResult::Accepted(source, _) = broker
            .claim(&plain, claim("source", false), None)
            .await
            .unwrap()
        else {
            panic!("source claim")
        };
        broker
            .act(
                &sink,
                Operation::Subscribe(
                    vec![SubscriptionRequest::legacy((
                        "read".into(),
                        QoS::AtLeastOnce,
                    ))],
                    broker.now(),
                ),
            )
            .await
            .unwrap();
        for (client, topic, qos) in [
            (&sink, "write", QoS::ExactlyOnce),
            (&source, "read", QoS::AtLeastOnce),
        ] {
            broker
                .act(
                    client,
                    Operation::Receive(Publication::legacy(
                        Publish {
                            topic: topic.into(),
                            payload: Bytes::from_static(b"offline"),
                            qos,
                            packet_id: PacketId::new(1),
                            dup: false,
                            retain: false,
                        },
                        broker.now(),
                    )),
                )
                .await
                .unwrap();
        }
        broker.shutdown_cluster().await.unwrap();
        drop(broker);

        let plugin = Arc::new(Acl {
            calls: Some(Mutex::default()),
            ..Default::default()
        });
        let external = SecurityHandle::default().with_external(0, plugin.clone());
        let broker = Broker::shared_database(
            BrokerConfig::default(),
            db.config(1),
            std::slice::from_ref(&external),
        )
        .await
        .unwrap();
        assert_eq!(broker.storage_metrics().parked_deliveries, 2);
        let request = claim("sink", true);
        // An abandoned preflight must not permanently thaw an offline inbox.
        broker.resolve_claim(&request).await.unwrap();
        assert_eq!(
            *plugin.calls.as_ref().unwrap().lock().unwrap(),
            [
                ("read".to_owned(), AclAccess::Read),
                ("write".to_owned(), AclAccess::Write),
            ]
        );
        assert_eq!(broker.storage_metrics().parked_deliveries, 2);
        let ClaimResult::Accepted(resumed, true) =
            broker.claim(&external, request, None).await.unwrap()
        else {
            panic!("resume claim")
        };
        assert!(matches!(broker.next_outbound(&resumed).await.unwrap(),
            Some(Outbound::Publish { delivery, .. }) if delivery.message.payload == b"offline"[..]));
        broker.shutdown_cluster().await.unwrap();
    }

    #[tokio::test]
    async fn journal_replay_uses_startup_plugin_registration_and_redrives_parked_read() {
        let db = crate::test_database::Postgres::new();
        let cluster = db.config(1);
        let reading = Arc::new(Notify::new());
        let security = |block_read| {
            SecurityHandle::default().with_external(
                0,
                Arc::new(Acl {
                    block_read,
                    reading: reading.clone(),
                    reuse_for: Duration::from_secs(60),
                    ..Acl::default()
                }),
            )
        };
        let start = |handle| {
            let cluster = cluster.clone();
            async move {
                Broker::shared_database(BrokerConfig::default(), cluster, &[handle])
                    .await
                    .unwrap()
            }
        };
        let sink_security = security(true);
        let broker = start(sink_security.clone()).await;
        let ClaimResult::Accepted(sink, false) = broker
            .claim(&sink_security, claim("sink", true), None)
            .await
            .unwrap()
        else {
            panic!("first sink claim");
        };
        let ClaimResult::Accepted(source, false) = broker
            .claim(&SecurityHandle::default(), claim("source", false), None)
            .await
            .unwrap()
        else {
            panic!("source claim");
        };
        assert!(matches!(
            broker
                .act(
                    &sink,
                    Operation::Subscribe(
                        vec![SubscriptionRequest::legacy((
                            "topic".into(),
                            QoS::AtLeastOnce
                        ))],
                        broker.now()
                    )
                )
                .await
                .unwrap(),
            Reply::Subscribed(_)
        ));
        broker
            .act(
                &source,
                Operation::Receive(Publication::legacy(
                    Publish {
                        topic: "topic".into(),
                        payload: Bytes::from_static(b"parked across restart"),
                        qos: QoS::AtLeastOnce,
                        packet_id: PacketId::new(1),
                        dup: false,
                        retain: false,
                    },
                    broker.now(),
                )),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), reading.notified())
            .await
            .unwrap();
        broker.shutdown_cluster().await.unwrap();
        drop(broker);

        // No post-start registration: a committed Subscribe needs the plugin
        // during recovery, not just when a new transport connects afterwards.
        let sink_security = security(false);
        let resumed = start(sink_security.clone()).await;
        let ClaimResult::Accepted(sink, true) = resumed
            .claim(&sink_security, claim("sink", true), None)
            .await
            .unwrap()
        else {
            panic!("persistent sink was not recovered");
        };
        let outbound = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(outbound) = resumed.next_outbound(&sink).await.unwrap() {
                    break outbound;
                }
                sink.ready.notified().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(outbound, Outbound::Publish { delivery, id, .. }
            if id == PacketId::new(1) && delivery.message.payload == b"parked across restart".as_slice()));
        resumed.shutdown_cluster().await.unwrap();
    }
}
