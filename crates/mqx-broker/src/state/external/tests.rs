use std::sync::atomic::{AtomicUsize, Ordering};

use mqx_auth::external::{Authorization, BoxFuture};

use super::*;

struct Plugin {
    shared_identity: bool,
    identity_calls: Option<Arc<AtomicUsize>>,
}

impl ExternalSecurity for Plugin {
    fn deny_special_chars(&self) -> bool {
        true
    }

    fn authenticate<'a>(
        &'a self,
        _client_id: &'a str,
        _username: Option<&'a str>,
        _password: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Verdict> {
        panic!("state must not authenticate")
    }

    fn acl_identity(&self, subject: Subject<'_>) -> Option<AclIdentity> {
        if let Some(calls) = &self.identity_calls {
            calls.fetch_add(1, Ordering::Relaxed);
        }
        Some(AclIdentity {
            client_id: (!self.shared_identity && !subject.binding.synthetic)
                .then(|| subject.client_id.into()),
            username: subject.username.map(Into::into),
        })
    }

    fn authorize<'a>(
        &'a self,
        _identity: &'a AclIdentity,
        _topic: &'a str,
        _access: AclAccess,
    ) -> BoxFuture<'a, Authorization> {
        panic!("state must not call the backend")
    }
}

const PLUGIN: u32 = 7;
const NOW: Duration = Duration::from_secs(9);

fn state(config: BrokerConfig) -> State {
    let state = State::new(Arc::new(config));
    state.external_plugins().insert(
        PLUGIN,
        Arc::new(Plugin {
            shared_identity: false,
            identity_calls: None,
        }),
    );
    state
}

fn claim(id: &str, clean_start: bool, external: bool) -> Claim {
    Claim {
        publisher: Publisher {
            id: id.into(),
            username: Some(id.into()),
            security: 0,
            dynamic_security: None,
            external: external.then_some((PLUGIN, Binding::default())),
            device_target: None,
        },
        clean_start,
        bridge: false,
        max_qos: QoS::ExactlyOnce,
        will: None,
        v5: None,
        now: NOW,
        internal_bridge: None,
        dynamic_security_revision: None,
        verdicts: Vec::new(),
        username_verified: false,
        iot_authorization: None,
    }
}

fn connect(state: &mut State, request: Claim) -> Lease {
    connect_on(state, Owner::LOCAL, request)
}

fn connect_on(state: &mut State, owner: Owner, request: Claim) -> Lease {
    let Reply::Claimed { lease, .. } = state
        .apply(Command::Claim {
            owner,
            token: [0; 16],
            request,
        })
        .reply
    else {
        panic!("expected claim to succeed");
    };
    lease
}

fn check(
    id: &str,
    topic: &str,
    access: AclAccess,
    verdict: Verdict,
    expires: Duration,
) -> ResolvedVerdict {
    ResolvedVerdict {
        key: VerdictKey {
            plugin: PLUGIN,
            identity: AclIdentity {
                client_id: Some(id.into()),
                username: Some(id.into()),
            },
            topic: topic.into(),
            access,
        },
        verdict,
        expires,
    }
}

fn receive(topic: &str, retain: bool) -> Operation {
    Operation::Receive(Publication::legacy(
        Publish {
            dup: false,
            qos: QoS::AtMostOnce,
            retain,
            topic: topic.into(),
            packet_id: None,
            payload: Bytes::from_static(b"payload"),
        },
        NOW,
    ))
}

fn subscribe(filters: &[&str]) -> Operation {
    Operation::Subscribe(
        filters
            .iter()
            .map(|filter| SubscriptionRequest::legacy(((*filter).into(), QoS::ExactlyOnce)))
            .collect(),
        NOW,
    )
}

fn entry(lease: &Lease, operations: Vec<Operation>) -> BatchEntry {
    BatchEntry::Act(Mutations {
        lease: lease.clone(),
        operations,
    })
}

fn authorized(lease: &Lease, operation: Operation, verdicts: Vec<ResolvedVerdict>) -> Command {
    Command::Batch(vec![entry(
        lease,
        vec![Operation::Authorize(verdicts), operation],
    )])
}

fn resolve(state: &mut State, verdicts: Vec<ResolvedVerdict>) -> Outcome {
    resolve_for(state, VerdictTarget::Session(Some(Owner::LOCAL)), verdicts)
}

fn resolve_for(
    state: &mut State,
    target: VerdictTarget,
    verdicts: Vec<ResolvedVerdict>,
) -> Outcome {
    state.apply(Command::ResolveVerdicts {
        now: NOW,
        target,
        verdicts,
    })
}

#[test]
fn parked_deliveries_round_trip_and_do_not_let_cached_deliveries_overtake() {
    let mut state = state(BrokerConfig::default());
    let source = connect(&mut state, claim("source", true, false));
    let subscriber = connect(&mut state, claim("subscriber", true, true));
    let permit_sub = check(
        "subscriber",
        "#",
        AclAccess::Subscribe,
        Verdict::Allow,
        Duration::ZERO,
    );
    state.apply(authorized(&subscriber, subscribe(&["#"]), vec![permit_sub]));

    let read =
        |topic, verdict, expires| check("subscriber", topic, AclAccess::Read, verdict, expires);
    let first = read("first", Verdict::Error, NOW);
    let second = read("second", Verdict::Allow, NOW);
    let parked = state.apply(Command::Act(source.clone(), receive("first", false)));
    assert_eq!(parked.reply, Reply::PublishReason(R::SUCCESS.0));
    assert_eq!(
        parked.effects,
        [Effect::NeedVerdicts {
            target: VerdictTarget::Session(Some(Owner::LOCAL)),
            keys: vec![first.key.clone()],
        }]
    );
    assert!(resolve(&mut state, vec![second]).effects.is_empty());
    assert!(
        state
            .apply(Command::Act(source.clone(), receive("second", false)))
            .effects
            .is_empty()
    );

    let before = state.snapshot();
    state.restore(&before).unwrap();
    assert_eq!(
        state.pending_verdicts(NOW),
        [(
            VerdictTarget::Session(Some(Owner::LOCAL)),
            vec![first.key.clone()]
        )]
    );
    let result = resolve(&mut state, vec![first]);
    assert!(
        matches!(&result.effects[..], [Effect::Deliver { owner, packet }]
        if *owner == subscriber.epoch && packet.message.topic.as_ref() == "second")
    );
    assert!(state.pending_verdicts(NOW).is_empty());
    assert_eq!(state.verdicts.entries.len(), 1);
    let cached = state.apply(Command::Act(source.clone(), receive("second", false)));
    assert!(
        matches!(&cached.effects[..], [Effect::Deliver { owner, packet }]
        if *owner == subscriber.epoch && packet.message.topic.as_ref() == "second")
    );
    let later = NOW + Duration::from_nanos(1);
    state.apply(Command::Expire(later));
    let mut next = receive("second", false);
    if let Operation::Receive(publication) = &mut next {
        publication.now = later;
    }
    let expired = state.apply(Command::Act(source, next));
    assert!(matches!(
        &expired.effects[..],
        [Effect::NeedVerdicts { .. }]
    ));
}

#[test]
fn a_stalled_acl_gate_cannot_bypass_queue_message_or_byte_limits() {
    for (max_queued_messages, max_queued_bytes) in [(2, 0), (0, 14)] {
        let mut state = state(BrokerConfig {
            max_queued_messages,
            max_queued_bytes,
            ..BrokerConfig::default()
        });
        let source = connect(&mut state, claim("source", true, false));
        let subscriber = connect(&mut state, claim("subscriber", true, true));
        let allow = |topic, access| check("subscriber", topic, access, Verdict::Allow, NOW);
        state.apply(authorized(
            &subscriber,
            subscribe(&["#"]),
            vec![allow("#", AclAccess::Subscribe)],
        ));
        assert!(
            resolve(
                &mut state,
                vec![
                    allow("second", AclAccess::Read),
                    allow("third", AclAccess::Read)
                ]
            )
            .effects
            .is_empty()
        );
        state.apply(Command::Act(source.clone(), receive("first", false)));
        state.apply(Command::Act(source.clone(), receive("second", false)));
        let snapshot = state.snapshot();
        state.restore(&snapshot).unwrap();
        state.apply(Command::Act(source.clone(), receive("third", false)));

        let result = resolve(&mut state, vec![allow("first", AclAccess::Read)]);
        let delivered: Vec<_> = result
            .effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Deliver { owner, packet } if *owner == subscriber.epoch => {
                    Some(packet.message.topic.as_ref())
                }
                _ => None,
            })
            .collect();
        assert_eq!(delivered, ["first", "second"]);
        assert_eq!(state.sys_counters.get(Metric::Dropped), 1);
        assert!(state.pending_verdicts(NOW).is_empty());
    }
}

#[test]
fn draining_acl_deliveries_and_wills_releases_burst_capacity() {
    let mut state = state(BrokerConfig::default());
    let source = connect(&mut state, claim("source", true, false));
    let subscriber = connect(&mut state, claim("subscriber", true, true));
    state.apply(authorized(
        &subscriber,
        subscribe(&["queue"]),
        vec![check(
            "subscriber",
            "queue",
            AclAccess::Subscribe,
            Verdict::Allow,
            NOW,
        )],
    ));

    let count = 80;
    let mut allowed_wills = Vec::new();
    for i in 0..count {
        state.apply(Command::Act(source.clone(), receive("queue", false)));
        let mut request = claim("will-owner", true, true);
        let topic = format!("wills/{i}");
        request.will = Some(LastWill {
            topic: topic.clone(),
            payload: Bytes::from_static(b"will"),
            qos: QoS::AtMostOnce,
            retain: true,
        });
        let lease = connect(&mut state, request);
        state.apply(Command::Act(
            lease,
            Operation::Disconnect {
                now: NOW,
                graceful: false,
                expiry: None,
            },
        ));
        allowed_wills.push(check(
            "will-owner",
            &topic,
            AclAccess::Write,
            Verdict::Allow,
            NOW,
        ));
    }
    let result = resolve(
        &mut state,
        vec![check(
            "subscriber",
            "queue",
            AclAccess::Read,
            Verdict::Allow,
            NOW,
        )],
    );
    assert_eq!(
        result
            .effects
            .iter()
            .filter(|effect| matches!(effect, Effect::Deliver { .. }))
            .count(),
        count
    );
    assert!(state.sessions[&subscriber.id].pending.capacity() <= 4);
    resolve_for(&mut state, VerdictTarget::Will, allowed_wills);
    assert_eq!(state.retained.count(), count as i64);
    assert_eq!(state.storage_metrics().queued_messages, 0);
}

#[test]
fn single_use_reads_consume_one_pin_on_the_requesting_owner() {
    let mut state = state(BrokerConfig::default());
    state.external_plugins().insert(
        PLUGIN,
        Arc::new(Plugin {
            shared_identity: true,
            identity_calls: None,
        }),
    );
    let other = Owner {
        node: 2,
        incarnation: [2; 16],
    };
    state.apply(Command::Boot {
        owner: other,
        previous: None,
        now: NOW,
    });
    let source = connect(&mut state, claim("source", true, false));
    let mut sub = check("shared", "topic", AclAccess::Subscribe, Verdict::Allow, NOW);
    sub.key.identity.client_id = None;
    let shared = |id| {
        let mut request = claim(id, true, true);
        request.publisher.username = Some("shared".into());
        request
    };
    let a = connect(&mut state, shared("a"));
    let b = connect(&mut state, shared("b"));
    let c = connect_on(&mut state, other, shared("c"));
    for lease in [&a, &b, &c] {
        state.apply(authorized(lease, subscribe(&["topic"]), vec![sub.clone()]));
    }
    let read = ResolvedVerdict {
        key: VerdictKey {
            access: AclAccess::Read,
            ..sub.key
        },
        verdict: Verdict::Allow,
        expires: Duration::ZERO,
    };
    assert_eq!(
        state
            .apply(Command::Act(source, receive("topic", false)))
            .effects
            .len(),
        3
    );
    assert!(matches!(
        &resolve_for(&mut state, VerdictTarget::Session(Some(other)), vec![read.clone()]).effects[..],
        [Effect::Deliver { owner, .. }] if *owner == c.epoch
    ));
    let first = resolve(&mut state, vec![read.clone()]);
    assert!(matches!(&first.effects[..], [
        Effect::Deliver { owner, .. },
        Effect::NeedVerdicts { target: VerdictTarget::Session(Some(Owner::LOCAL)), keys }
    ] if *owner == a.epoch && keys == std::slice::from_ref(&read.key)));
    let second = resolve(&mut state, vec![read]);
    assert!(matches!(&second.effects[..], [Effect::Deliver { owner, .. }] if *owner == b.epoch));
    assert!(state.pending_verdicts(NOW).is_empty());
}

#[test]
fn completion_and_dirty_retry_do_not_recheck_unrelated_parked_sessions() {
    let mut state = state(BrokerConfig::default());
    let identity_calls = Arc::new(AtomicUsize::new(0));
    state.external_plugins().insert(
        PLUGIN,
        Arc::new(Plugin {
            shared_identity: false,
            identity_calls: Some(identity_calls.clone()),
        }),
    );
    let source = connect(&mut state, claim("source", true, false));
    for i in 0..32 {
        let id = format!("subscriber-{i}");
        let sink = connect(&mut state, claim(&id, true, true));
        state.apply(authorized(
            &sink,
            subscribe(&["topic"]),
            vec![check(
                &id,
                "topic",
                AclAccess::Subscribe,
                Verdict::Allow,
                Duration::ZERO,
            )],
        ));
    }
    state.apply(Command::Act(source, receive("topic", false)));

    let target = VerdictTarget::Session(Some(Owner::LOCAL));
    let read = check(
        "subscriber-31",
        "topic",
        AclAccess::Read,
        Verdict::Allow,
        Duration::ZERO,
    );
    identity_calls.store(0, Ordering::Relaxed);
    assert!(!state.has_pending_request(
        NOW,
        VerdictTarget::Session(None),
        std::slice::from_ref(&read.key),
    ));
    assert!(state.has_pending_request(NOW, target, std::slice::from_ref(&read.key)));
    assert_eq!(identity_calls.load(Ordering::Relaxed), 0);
    assert!(matches!(
        &resolve(&mut state, vec![read.clone()]).effects[..],
        [Effect::Deliver { owner, .. }] if *owner == state.sessions["subscriber-31"].epoch
    ));
    assert!(!state.has_pending_request(NOW, target, &[read.key]));
    assert_eq!(identity_calls.load(Ordering::Relaxed), 1);
    assert_eq!(state.pending_verdicts(NOW).len(), 31);
}

#[test]
fn unrelated_completion_drains_expired_and_newly_cached_parked_heads() {
    let mut state = state(BrokerConfig::default());
    let source = connect(&mut state, claim("source", true, false));
    for (id, filter) in [("cached", "one"), ("expiring", "two/#")] {
        let sink = connect(&mut state, claim(id, true, true));
        state.apply(authorized(
            &sink,
            subscribe(&[filter]),
            vec![check(
                id,
                filter,
                AclAccess::Subscribe,
                Verdict::Allow,
                Duration::ZERO,
            )],
        ));
    }
    state.apply(Command::Act(source.clone(), receive("one", false)));
    let Operation::Receive(mut short_lived) = receive("two/first", false) else {
        unreachable!();
    };
    short_lived.expires = Some(NOW);
    state.apply(Command::Act(
        source.clone(),
        Operation::Receive(short_lived),
    ));
    state.apply(Command::Act(source.clone(), receive("two/second", false)));

    let later = NOW + Duration::from_secs(1);
    let permits = [("cached", "one"), ("expiring", "two/second")]
        .into_iter()
        .map(|(id, topic)| check(id, topic, AclAccess::Read, Verdict::Allow, later))
        .collect();
    assert!(
        state
            .apply(authorized(&source, subscribe(&["unused"]), permits))
            .effects
            .is_empty()
    );
    let target = VerdictTarget::Session(Some(Owner::LOCAL));
    assert!(state.has_pending_request(later, target, &[]));
    let outcome = state.apply(Command::ResolveVerdicts {
        now: later,
        target: VerdictTarget::Will,
        verdicts: Vec::new(),
    });
    assert!(matches!(&outcome.effects[..],
        [Effect::Deliver { packet: a, .. }, Effect::Deliver { packet: b, .. }]
            if a.message.topic.as_ref() == "one" && b.message.topic.as_ref() == "two/second"
    ));
    assert!(!state.has_pending_request(later, target, &[]));
}

#[test]
fn parked_head_with_a_resident_cache_entry_can_resolve_at_an_older_time() {
    let mut state = state(BrokerConfig::default());
    let source = connect(&mut state, claim("source", true, false));
    let sink = connect(&mut state, claim("sink", true, true));
    state.apply(authorized(
        &sink,
        subscribe(&["topic"]),
        vec![
            check("sink", "topic", AclAccess::Subscribe, Verdict::Allow, NOW),
            check("sink", "topic", AclAccess::Read, Verdict::Allow, NOW),
        ],
    ));
    let Operation::Receive(mut publication) = receive("topic", false) else {
        unreachable!();
    };
    publication.now += Duration::from_nanos(1);
    assert!(matches!(
        &state
            .apply(Command::Act(source, Operation::Receive(publication)))
            .effects[..],
        [Effect::NeedVerdicts { .. }]
    ));
    assert!(matches!(
        &resolve(&mut state, Vec::new()).effects[..],
        [Effect::Deliver { owner, .. }] if *owner == sink.epoch
    ));
}

#[test]
fn parked_head_observed_during_plugin_replacement_is_rechecked_after_swap_back() {
    let mut state = state(BrokerConfig::default());
    let original = state.external_plugins().get(PLUGIN).unwrap();
    let source = connect(&mut state, claim("source", true, false));
    let install = |state: &mut State, id, topic, shared_identity| {
        let sink = connect(state, claim(id, true, true));
        let mut permit = check(
            id,
            topic,
            AclAccess::Subscribe,
            Verdict::Allow,
            Duration::ZERO,
        );
        if shared_identity {
            permit.key.identity.client_id = None;
        }
        state.apply(authorized(&sink, subscribe(&[topic]), vec![permit]));
        state.apply(Command::Act(source.clone(), receive(topic, false)));
        sink
    };
    install(&mut state, "first", "one", false);
    state.external_plugins().insert(
        PLUGIN,
        Arc::new(Plugin {
            shared_identity: true,
            identity_calls: None,
        }),
    );
    let second = install(&mut state, "second", "two", true);
    state.external_plugins().insert(PLUGIN, original);

    let grant = check(
        "second",
        "two",
        AclAccess::Read,
        Verdict::Allow,
        Duration::ZERO,
    );
    let target = VerdictTarget::Session(Some(Owner::LOCAL));
    assert!(state.has_pending_request(NOW, target, std::slice::from_ref(&grant.key)));
    assert!(matches!(
        &resolve(&mut state, vec![grant]).effects[..],
        [Effect::Deliver { owner, .. }] if *owner == second.epoch
    ));
    assert_eq!(state.pending_verdicts(NOW).len(), 1);
}

#[test]
fn single_use_subscribe_pins_are_applied_in_filter_order() {
    let mut state = state(BrokerConfig::default());
    let sink = connect(&mut state, claim("sink", true, true));
    let op = subscribe(&["topic", "topic"]);
    let grant = check(
        "sink",
        "topic",
        AclAccess::Subscribe,
        Verdict::Allow,
        Duration::ZERO,
    );
    let deny = ResolvedVerdict {
        verdict: Verdict::Deny,
        ..grant.clone()
    };
    let pins = vec![grant, deny];
    assert_eq!(
        state.apply(authorized(&sink, op, pins)).reply,
        Reply::Batched(vec![vec![Reply::Subscribed(vec![
            SubscribeReturnCode::Success(QoS::ExactlyOnce),
            SubscribeReturnCode::Failure,
        ])]])
    );
}

#[test]
fn single_use_and_error_verdicts_do_not_escape_their_act_on_replay() {
    let mut state = state(BrokerConfig::default());
    let lease = connect(&mut state, claim("source", true, true));
    let write = |verdict| check("source", "topic", AclAccess::Write, verdict, Duration::ZERO);
    let cmd = Command::Batch(vec![
        entry(
            &lease,
            vec![
                Operation::Authorize(vec![write(Verdict::Allow)]),
                receive("topic", true),
            ],
        ),
        entry(&lease, vec![receive("topic", false)]),
        entry(
            &lease,
            vec![
                Operation::Authorize(vec![write(Verdict::Error)]),
                receive("topic", false),
            ],
        ),
    ]);
    let bytes = rmp_serde::to_vec(&cmd).unwrap();
    let outcome = state.apply(rmp_serde::from_slice(&bytes).unwrap());
    assert_eq!(
        outcome.reply,
        Reply::Batched(vec![
            vec![Reply::PublishReason(R::NO_MATCHING_SUBSCRIBERS.0)],
            vec![Reply::ExternalAclError],
            vec![Reply::ExternalAclError],
        ])
    );
    assert_eq!(state.retained.count(), 1);
    assert!(state.verdicts.entries.is_empty());
}

#[test]
fn reconnect_rechecks_known_verdicts_and_keeps_unforeseen_queued_messages() {
    let mut state = state(BrokerConfig::default());
    let source = connect(&mut state, claim("source", true, false));
    let subscriber = connect(&mut state, claim("subscriber", false, true));
    state.apply(authorized(
        &subscriber,
        subscribe(&["#"]),
        vec![check(
            "subscriber",
            "#",
            AclAccess::Subscribe,
            Verdict::Allow,
            Duration::ZERO,
        )],
    ));
    let read = |topic, verdict| {
        check(
            "subscriber",
            topic,
            AclAccess::Read,
            verdict,
            Duration::ZERO,
        )
    };
    for topic in ["known", "unforeseen"] {
        state.apply(authorized(
            &source,
            receive(topic, false),
            vec![read(topic, Verdict::Allow)],
        ));
    }
    let mut request = claim("subscriber", false, true);
    let error = read("known", Verdict::Error);
    let unforeseen = read("unforeseen", Verdict::Allow);
    assert!(matches!(&state.claim_verdicts(&request.publisher, NOW)[..],
        [VerdictRequest::Missing(first), VerdictRequest::Missing(second)]
            if first == &error.key && second == &unforeseen.key));
    request.verdicts.push(error);
    let encoded = rmp_serde::to_vec(&request).unwrap();
    let lease = connect(&mut state, rmp_serde::from_slice(&encoded).unwrap());
    let mut topics = Vec::new();
    state.sessions[&lease.id]
        .inbox
        .as_ref()
        .unwrap()
        .visit_messages(|message| topics.push(message.topic.to_string()));
    assert_eq!(topics, ["unforeseen"]);
}

#[test]
fn retained_acl_error_keeps_the_filter_and_stops_replay_and_later_filters() {
    let mut state = state(BrokerConfig::default());
    let source = connect(&mut state, claim("source", true, false));
    let subscriber = connect(&mut state, claim("subscriber", true, true));
    for topic in ["retained/first", "retained/error", "retained/unreached"] {
        state.apply(Command::Act(source.clone(), receive(topic, true)));
    }
    let operation = subscribe(&["retained/#", "later"]);
    let allow = check(
        "subscriber",
        "retained/#",
        AclAccess::Subscribe,
        Verdict::Allow,
        Duration::ZERO,
    );
    let first = check(
        "subscriber",
        "retained/first",
        AclAccess::Read,
        Verdict::Allow,
        Duration::ZERO,
    );
    let error = check(
        "subscriber",
        "retained/error",
        AclAccess::Read,
        Verdict::Error,
        Duration::ZERO,
    );
    let result = state.apply(authorized(
        &subscriber,
        operation,
        vec![allow, first, error],
    ));
    assert_eq!(
        result.reply,
        Reply::Batched(vec![vec![Reply::RetainedAclError]])
    );
    assert!(
        matches!(&result.effects[..], [Effect::Deliver { packet, .. }]
        if packet.retain && packet.message.topic.as_ref() == "retained/first")
    );
    assert!(
        state.sessions[&subscriber.id]
            .filters
            .contains_key("retained/#")
    );
    assert!(!state.sessions[&subscriber.id].filters.contains_key("later"));
}

#[test]
fn parked_retained_source_uses_synthetic_identity_and_remembers_the_read_grant() {
    let mut state = state(BrokerConfig {
        check_retain_source: true,
        ..BrokerConfig::default()
    });
    let source = connect(&mut state, claim("source", true, true));
    let subscriber = connect(&mut state, claim("subscriber", true, true));
    let write = check("source", "topic", AclAccess::Write, Verdict::Allow, NOW);
    state.apply(authorized(
        &source,
        receive("topic", true),
        vec![write.clone()],
    ));

    let sub = check(
        "subscriber",
        "topic",
        AclAccess::Subscribe,
        Verdict::Allow,
        Duration::ZERO,
    );
    let read = check(
        "subscriber",
        "topic",
        AclAccess::Read,
        Verdict::Allow,
        Duration::ZERO,
    );
    let outcome = state.apply(authorized(&subscriber, subscribe(&["topic"]), vec![sub]));
    assert_eq!(
        outcome.effects,
        [Effect::NeedVerdicts {
            target: VerdictTarget::Session(Some(Owner::LOCAL)),
            keys: vec![read.key.clone()]
        }]
    );
    let mut synthetic = write;
    synthetic.key.identity.client_id = None;
    synthetic.expires = Duration::ZERO;
    assert_eq!(
        resolve(&mut state, vec![read]).effects,
        [Effect::NeedVerdicts {
            target: VerdictTarget::Session(Some(Owner::LOCAL)),
            keys: vec![synthetic.key.clone()],
        }]
    );
    let snapshot = state.snapshot();
    state.restore(&snapshot).unwrap();
    assert!(matches!(&resolve(&mut state, vec![synthetic]).effects[..],
        [Effect::Deliver { packet, .. }] if packet.retain));
}

#[test]
fn parked_wills_and_delivery_survive_database_snapshot_but_not_standalone_persistence() {
    let mut state = state(BrokerConfig::default());
    let source = connect(&mut state, claim("source", false, false));
    let subscriber = connect(&mut state, claim("subscriber", false, true));
    state.apply(authorized(
        &subscriber,
        subscribe(&["pending"]),
        vec![check(
            "subscriber",
            "pending",
            AclAccess::Subscribe,
            Verdict::Allow,
            NOW,
        )],
    ));
    state.apply(Command::Act(source, receive("pending", false)));

    let will = |topic: &str| LastWill {
        topic: topic.into(),
        payload: Bytes::from_static(b"will"),
        qos: QoS::AtLeastOnce,
        retain: true,
    };
    let disconnect = |id| {
        Command::Act(
            id,
            Operation::Disconnect {
                graceful: false,
                now: NOW,
                expiry: None,
            },
        )
    };
    for (id, topic) in [("first", "will/first"), ("second", "will/second")] {
        let mut request = claim(id, true, true);
        request.will = Some(will(topic));
        let lease = connect(&mut state, request);
        state.apply(disconnect(lease));
    }
    let first = check(
        "first",
        "will/first",
        AclAccess::Write,
        Verdict::Error,
        Duration::ZERO,
    );
    let second = check(
        "second",
        "will/second",
        AclAccess::Write,
        Verdict::Allow,
        NOW,
    );
    assert!(resolve(&mut state, vec![second]).effects.is_empty());
    assert_eq!(state.pending_wills.ordered.len(), 2);
    assert!(state.sessions[&subscriber.id].pending.front().is_some());

    let persistent = state.persistent_snapshot(NOW);
    let mut restored = State::new(state.config.clone());
    assert!(restored.restore_persistence(persistent, NOW));
    assert!(restored.pending_verdicts(NOW).is_empty());
    assert!(restored.verdicts.entries.is_empty());
    assert!(
        restored.sessions[&subscriber.id]
            .publisher
            .external
            .is_some()
    );

    let snapshot = state.snapshot();
    state.restore(&snapshot).unwrap();
    assert_eq!(state.pending_wills.ordered.len(), 2);
    resolve_for(&mut state, VerdictTarget::Will, vec![first]);
    assert!(state.pending_wills.front().is_none());
    assert_eq!(state.retained.count(), 1);

    state.restore(&snapshot).unwrap();
    let deadline = NOW + crate::inbox::MAX_MESSAGE_AGE;
    state.apply(Command::Expire(deadline));
    assert!(state.pending_wills.front().is_none());
    assert_eq!(state.retained.count(), 0);
}

#[test]
fn pending_wills_share_queue_limits_and_expire_out_of_order_after_restore() {
    let mut state = state(BrokerConfig {
        storage: crate::StorageLimits {
            global_max_queued_messages: 2,
            global_max_queued_bytes: 7,
            ..Default::default()
        },
        ..Default::default()
    });
    let queue = |state: &mut State, topic: &str, payload: &'static [u8], expiry| {
        state.publish_will(
            PendingWill {
                source: claim("publisher", true, true).publisher,
                packet: LastWill {
                    topic: topic.into(),
                    payload: Bytes::from_static(payload),
                    qos: QoS::AtLeastOnce,
                    retain: true,
                },
                properties: vec![],
                expiry,
                internal_bridge: false,
                published_at: NOW,
            },
            NOW,
            &mut Vec::new(),
        );
    };
    queue(&mut state, "first", b"first", 0);
    queue(&mut state, "oversize", b"big", 0);
    queue(&mut state, "short", b"ok", 2);
    queue(&mut state, "full", b"", 0);
    assert_eq!(state.sys_counters.get(Metric::Dropped), 2);
    let snapshot = state.snapshot();
    state.restore(&snapshot).unwrap();
    assert_eq!(state.storage_metrics().queued_messages, 2);
    assert_eq!(state.storage_metrics().queued_bytes, 7);
    state.apply(Command::Expire(NOW + Duration::from_secs(3)));
    assert_eq!(state.storage_metrics().queued_bytes, 5);
    assert_eq!(state.storage_metrics().queued_messages, 1);
    queue(&mut state, "last", b"ok", 0);
    let allowed = ["first", "last"]
        .map(|topic| check("publisher", topic, AclAccess::Write, Verdict::Allow, NOW));
    resolve_for(&mut state, VerdictTarget::Will, allowed.into());
    assert!(state.retained.get("first").is_some());
    assert!(state.retained.get("last").is_some());
    assert_eq!(state.storage_metrics().queued_messages, 0);
    assert_eq!(state.storage_metrics().queued_bytes, 0);
}

#[test]
fn iot_session_resume_never_indexes_an_empty_verdict_queue() {
    let mut state = state(BrokerConfig::default());
    *state.iot = Some(Box::default());
    connect(&mut state, claim("subscriber", false, true));
    connect(&mut state, claim("subscriber", false, true));
    assert!(state.pending_verdicts(NOW).is_empty());
    assert!(resolve(&mut state, Vec::new()).effects.is_empty());
}

#[test]
fn indexed_queue_sweep_expires_due_acl_deliveries_before_their_own_tick() {
    let mut state = state(BrokerConfig::default());
    let first_tick = Duration::from_secs(3600);
    let sec = Duration::from_secs(1);
    for (id, expires) in [
        ("due", first_tick + sec),
        ("later", first_tick * 2 + sec),
        ("trigger", first_tick),
    ] {
        let lease = connect(&mut state, claim(id, true, true));
        state.apply(authorized(
            &lease,
            subscribe(&[id]),
            vec![check(
                id,
                id,
                AclAccess::Subscribe,
                Verdict::Allow,
                Duration::ZERO,
            )],
        ));
        let Operation::Receive(publication) = receive(id, false) else {
            unreachable!();
        };
        let mut message = publication.into_message(claim("source", true, false).publisher);
        Arc::make_mut(&mut message).broker_expires = Some(expires);
        state.publish(message, NOW, &mut Vec::new());
    }
    assert_eq!(state.next_expiry(), Some(first_tick));
    let bytes = state.snapshot();
    let mut original = state.restore(&bytes).unwrap();
    assert_eq!(
        state.queue_expiry.deadlines,
        original.queue_expiry.deadlines
    );
    for broker in [&mut state, &mut original] {
        broker.apply(Command::Expire(first_tick + sec));
        assert!(broker.sessions["due"].pending.is_empty());
        assert!(broker.sessions["trigger"].pending.is_empty());
        assert_eq!(broker.sessions["later"].pending.len(), 1);
        assert_eq!(broker.next_expiry(), Some(first_tick * 3));
        assert_eq!(broker.queue_expiry.deadlines.len(), 1);
    }
    assert_eq!(state.snapshot(), original.snapshot());
}

#[test]
fn partial_acl_redrive_removes_only_the_drained_head_deadline() {
    let mut state = state(BrokerConfig::default());
    let lease = connect(&mut state, claim("subscriber", true, true));
    state.apply(authorized(
        &lease,
        subscribe(&["#"]),
        vec![check(
            "subscriber",
            "#",
            AclAccess::Subscribe,
            Verdict::Allow,
            Duration::ZERO,
        )],
    ));
    let hour = Duration::from_secs(3600);
    for (topic, expires) in [("head", hour), ("tail", hour * 3)] {
        let Operation::Receive(publication) = receive(topic, false) else {
            unreachable!();
        };
        let mut message = publication.into_message(claim("source", true, false).publisher);
        Arc::make_mut(&mut message).broker_expires = Some(expires);
        state.publish(message, NOW, &mut Vec::new());
    }
    resolve(
        &mut state,
        vec![check(
            "subscriber",
            "head",
            AclAccess::Read,
            Verdict::Deny,
            Duration::ZERO,
        )],
    );
    assert_eq!(
        state.queue_expiry.deadlines,
        BTreeSet::from([(hour * 3, lease.id.clone())])
    );
    assert_eq!(state.sessions[&lease.id].pending_bytes, b"payload".len());
    let bytes = state.snapshot();
    let mut original = state.restore(&bytes).unwrap();
    assert_eq!(
        state.queue_expiry.deadlines,
        original.queue_expiry.deadlines
    );
    for broker in [&mut state, &mut original] {
        broker.apply(Command::Expire(hour));
        assert_eq!(broker.next_expiry(), Some(hour * 3));
        assert_eq!(broker.sessions[&lease.id].pending.len(), 1);
    }
    assert_eq!(state.snapshot(), original.snapshot());
}
