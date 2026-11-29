use std::collections::HashSet;

use super::*;
use crate::sys::{UPTIME_TOPIC, VERSION_PAYLOAD, VERSION_TOPIC};

// Mosquitto database.c counts each base message once, even when multiple
// subscriptions or a retained slot reference it.
#[derive(Default)]
pub(crate) struct Store<'a> {
    seen: HashSet<*const Message>,
    bytes: i64,
    retained: Option<&'a Retained>,
    probe_limit: usize,
    overlap_count: i64,
    overlap_bytes: i64,
}

impl<'a> Store<'a> {
    fn with_retained(retained: &'a Retained) -> Self {
        // Probe an exact topic for each unique external message only while
        // their number is small relative to the tree. Beyond this budget use
        // the pointer set to scan retained slots, as for legacy mismatched keys.
        let probe_limit = if retained.has_canonical_paths() {
            (retained.count() / 8).min(64) as usize
        } else {
            0
        };
        Self {
            retained: Some(retained),
            probe_limit,
            ..Self::default()
        }
    }

    pub(crate) fn visit(&mut self, message: &Arc<Message>) {
        if self.seen.insert(Arc::as_ptr(message)) {
            let bytes = message.payload.len() as i64;
            self.bytes += bytes;
            if self.probe_limit != 0 {
                // Disable probing permanently after either budget is exceeded.
                if self.seen.len() > self.probe_limit || message.topic.len() > 256 {
                    self.probe_limit = 0;
                } else if self
                    .retained
                    .and_then(|retained| retained.get(&message.topic))
                    .is_some_and(|slot| Arc::ptr_eq(slot, message))
                {
                    self.overlap_count += 1;
                    self.overlap_bytes += bytes;
                }
            }
        }
    }

    fn totals(&self) -> (i64, i64) {
        let (mut count, mut bytes) = (self.count(), self.bytes());
        let Some(retained) = self.retained else {
            return (count, bytes);
        };
        count += retained.count();
        bytes += retained.bytes();
        // An empty pointer set always takes this path, even without probes.
        if self.probe_limit != 0 || self.seen.is_empty() {
            return (count - self.overlap_count, bytes - self.overlap_bytes);
        }
        if retained.has_messages() {
            retained.for_each_stored(|message, _| {
                if self.seen.contains(&Arc::as_ptr(message)) {
                    count -= 1;
                    bytes -= message.payload.len() as i64;
                }
            });
        }
        (count, bytes)
    }

    pub(crate) fn count(&self) -> i64 {
        self.seen.len() as i64
    }

    pub(crate) fn bytes(&self) -> i64 {
        self.bytes
    }
}

impl State {
    pub(crate) fn gauges(&self, values: &mut Values) {
        values.set(Metric::Sessions, self.sessions.len() as i64);
        let shared: usize = self.groups.values().map(|group| group.members.len()).sum();
        let subscriptions: usize = self
            .sessions
            .values()
            .map(|session| session.filters.len())
            .sum();
        values.set(Metric::SharedSubscriptions, shared as i64);
        values.set(Metric::Subscriptions, (subscriptions - shared) as i64);
        values.set(Metric::Retained, self.retained.count());
    }

    fn visit_persistent_store(&self, store: &mut Store<'_>) {
        for inbox in self
            .sessions
            .values()
            .filter_map(|session| session.inbox.as_ref())
        {
            inbox.visit_messages(|message| store.visit(message));
        }
    }

    pub(crate) fn cluster_store(&self, now: u64, startup: bool) -> (i64, i64) {
        // Arc sharing is local to a process and can change on snapshot restore.
        // Only the leader counts base records; deterministic apply uses that
        // observation rather than independently relying on pointer identity.
        let mut store = Store::with_retained(&self.retained);
        self.visit_persistent_store(&mut store);
        let (mut count, mut bytes) = store.totals();
        if self.config.retain_available {
            let startup = startup && self.sys.wall.is_none();
            let uptime = if startup { 0 } else { self.sys.uptime(now) };
            if startup {
                count += 1;
                bytes += VERSION_PAYLOAD.len() as i64;
            }
            if let Some(previous) = self
                .retained
                .get(UPTIME_TOPIC)
                .filter(|message| Arc::strong_count(message) == 1)
            {
                bytes -= previous.payload.len() as i64;
            } else {
                count += 1;
            }
            bytes += i64::from(uptime.checked_ilog10().unwrap_or(0)) + "0 seconds".len() as i64;
        }
        (count, bytes)
    }

    pub(crate) fn sample_sys(
        &mut self,
        tick: Tick,
        effects: &mut Vec<Effect>,
        transient_store: impl FnOnce(&mut Store<'_>),
    ) {
        let Tick {
            wall,
            predecessor,
            now,
            startup,
            nodes,
            cluster_store,
        } = tick;
        // A leader can race a tick from its predecessor. Match the sample
        // generation, not the wall clock, which can legitimately go backward.
        if predecessor != self.sys.generation || self.sys.wall == Some(wall) {
            return;
        }
        let startup = startup && self.sys.wall.is_none();
        // Keep sampling and uptime on wall time. Only the MQTT publications'
        // routing and age use the committed logical clock where available.
        let time = self.clock.unwrap_or_else(|| Duration::from_secs(wall));
        let mut sampler = std::mem::take(&mut self.sys);
        if startup {
            self.publish_system(
                VERSION_TOPIC,
                Bytes::from_static(VERSION_PAYLOAD.as_bytes()),
                time,
                None,
                effects,
            );
        }
        let uptime = if startup { 0 } else { sampler.uptime(now) };
        self.publish_system(
            UPTIME_TOPIC,
            Bytes::from(format!("{uptime} seconds")),
            time,
            None,
            effects,
        );
        // sys_tree.c: sys_tree__update samples after enqueuing uptime, and
        // before enqueuing loads and integer metrics.
        let mut values = self.sys_counters;
        self.gauges(&mut values);
        let (stored, bytes) = cluster_store.unwrap_or_else(|| {
            let mut store = Store::with_retained(&self.retained);
            self.visit_persistent_store(&mut store);
            transient_store(&mut store);
            // With retain_available false, uptime may be queued only for
            // transient subscribers; its base record is live until dispatch.
            for effect in effects.iter() {
                if let Effect::Deliver { packet, .. } = effect {
                    store.visit(&packet.message);
                }
            }
            store.totals()
        });
        values.set(Metric::Stored, stored);
        values.set(Metric::StoredBytes, bytes);
        let values = sampler.combine(values, nodes);
        sampler.sample(wall, now, values, startup, |topic, payload| {
            self.publish_system(topic, Bytes::from(payload), time, None, effects);
        });
        self.sys = sampler;
    }

    // database.c: db__messages_easy_queue with a NULL context is broker-origin.
    pub(super) fn publish_system(
        &mut self,
        topic: &str,
        payload: Bytes,
        now: Duration,
        expires: Option<Duration>,
        effects: &mut Vec<Effect>,
    ) {
        self.publish(
            Message {
                source: Publisher {
                    id: Arc::from(""),
                    username: None,
                    security: 0,
                    dynamic_security: None,
                    external: None,
                    device_target: None,
                },
                topic: topic.into(),
                payload,
                qos: QoS::ExactlyOnce,
                retain: expires.is_none() && self.config.retain_available,
                properties: Vec::new(),
                expires,
                broker_expires: None,
            }
            .published(now),
            now,
            effects,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::{PersistentOutgoing, PersistentSession, PersistentState};

    #[test]
    fn store_totals_agree_across_sparse_and_dense_overlap() {
        let mut state = State::default();
        for i in 0..512 {
            state.publish_system(
                &format!("retained/{i}"),
                Bytes::from_static(b"abc"),
                Duration::ZERO,
                None,
                &mut Vec::new(),
            );
        }
        let shared = state.retained.get("retained/0").unwrap();
        let same_value = Arc::new((**shared).clone());
        let mut store = Store::with_retained(&state.retained);
        assert_eq!(store.totals(), (512, 1536));

        store.visit(shared);
        store.visit(shared);
        store.visit(&same_value);
        assert_ne!(store.probe_limit, 0);
        assert_eq!(store.overlap_count, 1);
        assert_eq!(store.totals(), (513, 1539));

        for i in 1..64 {
            store.visit(state.retained.get(&format!("retained/{i}")).unwrap());
        }
        assert_eq!(store.probe_limit, 0);
        assert_eq!(store.totals(), (513, 1539));
    }

    #[test]
    fn store_falls_back_to_pointer_scan_for_mismatched_snapshot_slot() {
        #[derive(Default, serde::Serialize)]
        struct OldBranch {
            children: BTreeMap<String, Self>,
            message: Option<Arc<Message>>,
        }

        let mut state = State::default();
        state.publish_system(
            "original",
            Bytes::from_static(b"abc"),
            Duration::ZERO,
            None,
            &mut Vec::new(),
        );
        let original = state.retained.get("original").unwrap().clone();
        let ordinary = OldBranch {
            children: (0..8)
                .map(|i| {
                    (
                        format!("alias-{i}"),
                        OldBranch {
                            message: Some(original.clone()),
                            ..OldBranch::default()
                        },
                    )
                })
                .collect(),
            ..OldBranch::default()
        };
        let bytes = rmp_serde::to_vec(&(ordinary, OldBranch::default())).unwrap();
        let retained: Retained = rmp_serde::from_slice(&bytes).unwrap();
        let mut store = Store::with_retained(&retained);
        assert_eq!(store.probe_limit, 0);
        assert_eq!(store.totals(), (8, 24));
        store.visit(retained.get("alias-0").unwrap());
        assert_eq!(store.totals(), (8, 24));
        store.visit(&original);
        assert_eq!(store.totals(), (9, 27));
    }

    #[test]
    fn standalone_store_deduplicates_retained_and_deliveries() {
        let mut state = State::default();
        let mut effects = Vec::new();
        for (topic, payload) in [("shared", b"abc".as_slice()), ("retained-only", b"other")] {
            state.publish_system(
                topic,
                Bytes::from_static(payload),
                Duration::ZERO,
                None,
                &mut effects,
            );
        }
        let shared = state.retained.get("shared").unwrap().clone();
        for message in [shared.clone(), Arc::new((*shared).clone())] {
            effects.push(Effect::Deliver {
                owner: 1,
                packet: Delivery {
                    message,
                    qos: QoS::ExactlyOnce,
                    retain: false,
                    dedup_id: None,
                    subscription_identifier: 0,
                },
            });
        }
        state.sample_sys(
            Tick {
                wall: 1,
                predecessor: 0,
                now: 1,
                startup: false,
                nodes: BTreeMap::new(),
                cluster_store: None,
            },
            &mut effects,
            |store| {
                store.visit(&shared);
                store.visit(&shared);
            },
        );
        let tree = state.sys.snapshot(1);
        let sample = |key| {
            tree.entries()
                .find(|&(topic, _)| topic == key)
                .map(|(_, n)| n)
        };
        assert_eq!(sample("$SYS/broker/messages/stored"), Some(4));
        assert_eq!(sample("$SYS/broker/store/messages/bytes"), Some(20));
    }

    #[test]
    fn systree_resumes_after_clock_rollback_without_replaying_a_stale_tick() {
        let mut state = State::default();
        let mut sample = |predecessor, wall, startup| {
            state.sample_sys(
                Tick {
                    predecessor,
                    wall,
                    now: wall,
                    startup,
                    nodes: BTreeMap::new(),
                    cluster_store: Some((0, 0)),
                },
                &mut Vec::new(),
                |_| {},
            );
            state.retained.get(UPTIME_TOPIC).unwrap().payload.clone()
        };
        assert_eq!(sample(0, 100, true), "0 seconds");
        assert_eq!(sample(1, 120, false), "20 seconds");
        assert_eq!(sample(2, 1, false), "20 seconds");
        assert_eq!(sample(2, 121, false), "20 seconds");
        assert_eq!(sample(3, 6, false), "25 seconds");
    }

    #[test]
    fn cluster_store_projects_uptime_replacement_from_sampled_references() {
        let mut state = State::default();
        state.publish_system(
            UPTIME_TOPIC,
            Bytes::from_static(b"old"),
            Duration::ZERO,
            None,
            &mut Vec::new(),
        );
        assert_eq!(state.cluster_store(0, false), (1, 9));
        let uptime = state.retained.get(UPTIME_TOPIC).unwrap().clone();

        let image = PersistentState {
            sessions: vec![PersistentSession {
                publisher: Publisher {
                    id: "subscriber".into(),
                    ..uptime.source.clone()
                },
                last_mid: 0,
                expiry_interval: None,
                expires: None,
                bridge: None,
                subscriptions: Vec::new(),
                outgoing: vec![PersistentOutgoing {
                    message: Some(0),
                    id: None,
                    qos: QoS::ExactlyOnce,
                    retain: false,
                    dup: false,
                    release: false,
                    queued: true,
                    identifier: 0,
                }],
                incoming: Vec::new(),
            }],
            messages: vec![uptime],
            retained: vec![0],
            ..PersistentState::default()
        };
        for from_mosquitto in [false, true] {
            let mut restored = State::default();
            assert!(restored.restore_persistence(
                PersistentState {
                    from_mosquitto,
                    ..image.clone()
                },
                Duration::ZERO,
            ));
            assert_eq!(
                (restored.retained.count(), restored.retained.bytes()),
                (1, 3)
            );
            assert_eq!(restored.cluster_store(10, false), (2, 13));
        }
    }
}
