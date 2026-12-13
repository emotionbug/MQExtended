use super::*;

mod external_security;
mod iot_logging;

struct ClusterFixture {
    brokers: [Broker; 3],
    _db: test_database::Postgres,
}
impl ClusterFixture {
    async fn new(config: BrokerConfig) -> Self {
        let config = BrokerConfig {
            allow_anonymous: true,
            ..config
        };
        let db = test_database::Postgres::new();
        let (a, b, c) = tokio::try_join!(
            Broker::shared_database(config.clone(), db.config(1), &[]),
            Broker::shared_database(config.clone(), db.config(2), &[]),
            Broker::shared_database(config, db.config(3), &[]),
        )
        .unwrap();
        Self {
            brokers: [a, b, c],
            _db: db,
        }
    }
    async fn shutdown(self) {
        for broker in self.brokers {
            if broker.database_status().unwrap().2 {
                broker.shutdown_cluster().await.unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn committed_limits_reach_existing_clients_and_new_connects() {
    let cluster = ClusterFixture::new(BrokerConfig::default()).await;
    let [a, b, c] = &cluster.brokers;
    let mut source = connected(a, "source", true, false).await;
    let mut sink = connected(c, "sink", true, false).await;
    sink.subscribe(&[("route/#", Q1), ("route/exact", Q1)], &[Q1, Q1])
        .await;
    // The wildcard-only delivery proves which exact-topic copies preceded it.
    let probe = |payload: &'static [u8]| {
        let mut input = BytesMut::new();
        for packet in [
            publish("route/exact", payload, Q0, 0),
            publish("route/barrier", b"ok", Q0, 0),
        ] {
            encode(&Packet::Publish(packet), &mut input).unwrap();
        }
        input
    };
    source.io.write_all(&probe(b"old")).await.unwrap();
    for _ in 0..2 {
        sink.expect(Packet::Publish(publish("route/exact", b"old", Q0, 0)))
            .await;
    }
    sink.expect(Packet::Publish(publish("route/barrier", b"ok", Q0, 0)))
        .await;

    let mut limits = b.reloadable_limits();
    limits.message_size_limit = 2;
    limits.upgrade_outgoing_qos = true;
    limits.allow_duplicate_messages = false;
    limits.clientid_prefixes = Some("new-".into());
    b.reload_limits(limits.clone()).await.unwrap();
    for broker in &cluster.brokers {
        assert_eq!(broker.reloadable_limits(), limits);
    }

    source
        .send(Packet::Publish(publish("route/exact", b"large", Q1, 11)))
        .await;
    source.expect(Packet::PubAck(mid(11))).await;
    source.io.write_all(&probe(b"ok")).await.unwrap();
    sink.expect(Packet::Publish(publish("route/exact", b"ok", Q1, 1)))
        .await;
    // The suppressed duplicate still consumes MID 2. Unlike PINGRESP, this
    // delivery cannot pass an unexpected oversized or duplicate PUBLISH.
    sink.expect(Packet::Publish(publish("route/barrier", b"ok", Q1, 3)))
        .await;
    let (mut rejected, _) = Client::spawn(c, ConnectionInfo::default());
    rejected
        .connect(request("no-prefix", true), Code::NotAuthorized, false)
        .await;

    sink.disconnect().await;
    source.disconnect().await;
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordered_database_delivery_includes_retained_qos2() {
    let cluster = ClusterFixture::new(BrokerConfig::default()).await;
    let [a, b, c] = &cluster.brokers;
    let mut source = connected(a, "source", true, false).await;
    let mut sink = connected(b, "sink", true, false).await;
    let mut third = connected(c, "third", false, false).await;
    sink.subscribe(&[("samples/#", Q2)], &[Q2]).await;
    source
        .send(Packet::Publish(publish("samples/temp", b"q0", Q0, 0)))
        .await;
    sink.expect(Packet::Publish(publish("samples/temp", b"q0", Q0, 0)))
        .await;
    source
        .send(Packet::Publish(publish("samples/temp", b"q1", Q1, 31)))
        .await;
    source.expect(Packet::PubAck(mid(31))).await;
    sink.expect(Packet::Publish(publish("samples/temp", b"q1", Q1, 1)))
        .await;
    sink.send(Packet::PubAck(mid(1))).await;
    source
        .send(Packet::Publish(Publish {
            retain: true,
            ..publish("samples/temp", b"q2 retained", Q2, 32)
        }))
        .await;
    source.expect(Packet::PubRec(mid(32))).await;
    source.send(Packet::PubRel(mid(32))).await;
    source.expect(Packet::PubComp(mid(32))).await;
    sink.expect(Packet::Publish(publish(
        "samples/temp",
        b"q2 retained",
        Q2,
        2,
    )))
    .await;
    sink.send(Packet::PubRec(mid(2))).await;
    sink.expect(Packet::PubRel(mid(2))).await;
    sink.send(Packet::PubComp(mid(2))).await;

    third.subscribe(&[("samples/#", Q1)], &[Q1]).await;
    third
        .expect(Packet::Publish(Publish {
            retain: true,
            ..publish("samples/temp", b"q2 retained", Q1, 1)
        }))
        .await;
    third.send(Packet::PubAck(mid(1))).await;
    source.disconnect().await;
    sink.disconnect().await;
    third.disconnect().await;
    cluster.shutdown().await;
}

// MQTT ACK order follows the input stream. A retained update also publishes
// live, so later deliveries must wait for it on every destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_publishers_keep_order_across_live_and_retained_deliveries() {
    let cluster = ClusterFixture::new(BrokerConfig::default()).await;
    let [a, b, c] = &cluster.brokers;
    let mut first = connected(b, "first", true, false).await;
    let mut second = connected(c, "second", true, false).await;
    let mut durable = connected(c, "durable", false, false).await;
    first.subscribe(&[("live", Q1)], &[Q1]).await;
    second.subscribe(&[("live", Q1)], &[Q1]).await;
    durable.subscribe(&[("inbox", Q1)], &[Q1]).await;
    let mut source = connected(a, "source", true, false).await;
    let mut input = BytesMut::new();
    for publish in [
        publish("live", b"first", Q1, 21),
        Publish {
            retain: true,
            ..publish("live", b"second", Q1, 22)
        },
        publish("inbox", b"replicated", Q1, 23),
        publish("live", b"third", Q0, 0),
        publish("live", b"fourth", Q1, 24),
    ] {
        encode(&Packet::Publish(publish), &mut input).unwrap();
    }
    encode(&Packet::PingReq, &mut input).unwrap();
    source.io.write_all(&input).await.unwrap();
    for id in 21..=24 {
        source.expect(Packet::PubAck(mid(id))).await;
    }
    source.expect(Packet::PingResp).await;
    for sink in [&mut first, &mut second] {
        for packet in [
            publish("live", b"first", Q1, 1),
            publish("live", b"second", Q1, 2),
            publish("live", b"third", Q0, 0),
            publish("live", b"fourth", Q1, 3),
        ] {
            sink.expect(Packet::Publish(packet)).await;
        }
    }
    first.disconnect().await;
    second.disconnect().await;
    durable
        .expect(Packet::Publish(publish("inbox", b"replicated", Q1, 1)))
        .await;
    durable.disconnect().await;
    source.disconnect().await;
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raised_packet_limit_reaches_both_transient_and_durable_inboxes() {
    let cluster = ClusterFixture::new(BrokerConfig {
        max_packet_size: 3_000_000,
        ..BrokerConfig::default()
    })
    .await;
    let [a, b, c] = &cluster.brokers;
    let mut source = connected(a, "source", true, false).await;
    let mut live = connected(b, "live", true, false).await;
    let mut durable = connected(c, "durable", false, false).await;
    live.subscribe(&[("wide/live", Q1)], &[Q1]).await;
    durable.subscribe(&[("wide/durable", Q1)], &[Q1]).await;

    let bytes = Bytes::from(vec![b'!'; 2_200_000]);
    for (topic, recipient) in [("wide/live", &mut live), ("wide/durable", &mut durable)] {
        source
            .send(Packet::Publish(Publish {
                payload: bytes.clone(),
                ..publish(topic, b"", Q1, 42)
            }))
            .await;
        source.expect(Packet::PubAck(mid(42))).await;
        recipient
            .expect(Packet::Publish(Publish {
                payload: bytes.clone(),
                ..publish(topic, b"", Q1, 1)
            }))
            .await;
        recipient.send(Packet::PubAck(mid(1))).await;
    }
    source.disconnect().await;
    live.disconnect().await;
    durable.disconnect().await;
    cluster.shutdown().await;
}

// src/handle_connect.c: connect__on_authorised sends a takeover will only
// when the previous or successor connection is clean on MQTT 3.x.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_node_claim_fences_old_socket_and_preserves_mosquitto_will_rules() {
    let cluster = ClusterFixture::new(BrokerConfig::default()).await;
    let [a, b, c] = &cluster.brokers;
    let mut sink = connected(c, "sink", true, false).await;
    sink.subscribe(&[("events/#", Q0)], &[Q0]).await;
    for (index, (old_clean, new_clean)) in
        [(false, false), (false, true), (true, false), (true, true)]
            .into_iter()
            .enumerate()
    {
        let id = format!("same-{index}");
        let (mut previous, finished) = Client::spawn(a, ConnectionInfo::default());
        previous
            .connect(
                Connect {
                    will: Some(will("events/will")),
                    ..request(&id, old_clean)
                },
                Code::Accepted,
                false,
            )
            .await;
        let mut successor = connected(b, &id, new_clean, !old_clean && !new_clean).await;
        assert_eq!(previous.recv().await, None);
        finished.await.unwrap().unwrap();
        // A later publication is an ordered barrier on C, unlike PINGRESP.
        successor
            .send(Packet::Publish(publish("events/barrier", b"here", Q1, 19)))
            .await;
        successor.expect(Packet::PubAck(mid(19))).await;
        if old_clean || new_clean {
            sink.expect(Packet::Publish(publish("events/will", b"gone", Q0, 0)))
                .await;
        }
        sink.expect(Packet::Publish(publish("events/barrier", b"here", Q0, 0)))
            .await;
        successor.disconnect().await;
    }
    sink.disconnect().await;
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_loss_publishes_wills_and_preserves_retention_and_inbox_for_another_owner() {
    let cluster = ClusterFixture::new(BrokerConfig {
        max_inflight_messages: 1,
        ..BrokerConfig::default()
    })
    .await;
    let [a, b, c] = &cluster.brokers;
    let mut subscriber = connected(a, "persistent", false, false).await;
    subscriber.subscribe(&[("data", Q1)], &[Q1]).await;
    let mut watcher = connected(b, "watcher", true, false).await;
    watcher.subscribe(&[("status", Q0)], &[Q0]).await;
    let (mut doomed, _) = Client::spawn(a, ConnectionInfo::default());
    doomed
        .connect(
            Connect {
                will: Some(LastWill {
                    retain: true,
                    ..will("status")
                }),
                ..request("lost", true)
            },
            Code::Accepted,
            false,
        )
        .await;
    let mut publisher = connected(c, "publisher", false, false).await;
    publisher
        .send(Packet::Publish(Publish {
            retain: true,
            ..publish("history", b"before", Q1, 1)
        }))
        .await;
    publisher.expect(Packet::PubAck(mid(1))).await;
    publisher
        .send(Packet::Publish(publish("data", b"unacked", Q1, 2)))
        .await;
    publisher.expect(Packet::PubAck(mid(2))).await;
    subscriber
        .expect(Packet::Publish(publish("data", b"unacked", Q1, 1)))
        .await;

    // Retire this broker before closing the sockets. The lease loss must publish the will.
    a.shutdown_cluster().await.unwrap();
    assert_eq!(subscriber.recv().await, None);
    assert_eq!(doomed.recv().await, None);
    watcher
        .expect(Packet::Publish(publish("status", b"gone", Q0, 0)))
        .await;
    publisher
        .send(Packet::Publish(publish("data", b"offline", Q1, 3)))
        .await;
    publisher.expect(Packet::PubAck(mid(3))).await;

    let mut resumed = connected(b, "persistent", false, true).await;
    resumed
        .expect(Packet::Publish(Publish {
            dup: true,
            ..publish("data", b"unacked", Q1, 1)
        }))
        .await;
    resumed.send(Packet::PubAck(mid(1))).await;
    resumed
        .expect(Packet::Publish(publish("data", b"offline", Q1, 2)))
        .await;
    resumed.send(Packet::PubAck(mid(2))).await;
    let mut history = connected(c, "history-reader", true, false).await;
    history
        .subscribe(&[("history", Q1), ("status", Q0)], &[Q1, Q0])
        .await;
    history
        .expect(Packet::Publish(Publish {
            retain: true,
            ..publish("history", b"before", Q1, 1)
        }))
        .await;
    history
        .expect(Packet::Publish(Publish {
            retain: true,
            ..publish("status", b"gone", Q0, 0)
        }))
        .await;
    history.disconnect().await;
    resumed.disconnect().await;
    publisher.disconnect().await;
    watcher.disconnect().await;
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicated_acl_reload_rechecks_original_retained_source_across_nodes() {
    let cluster = ClusterFixture::new(BrokerConfig::default()).await;
    let [a, b, c] = &cluster.brokers;
    let security =
        SecurityHandle::with_id(91, None, Some(b"topic write history\n".to_vec())).unwrap();
    let info = ConnectionInfo {
        listener: Arc::new(ListenerPolicy {
            security: security.clone(),
            ..ListenerPolicy::default()
        }),
        ..ConnectionInfo::default()
    };
    let (mut source, _) = Client::spawn(a, info);
    source
        .connect(request("source", true), Code::Accepted, false)
        .await;
    source
        .send(Packet::Publish(Publish {
            retain: true,
            ..publish("history", b"stored", Q1, 1)
        }))
        .await;
    source.expect(Packet::PubAck(mid(1))).await;
    source.disconnect().await;
    let mut sink = connected(b, "sink", true, false).await;
    sink.subscribe(&[("history", Q1)], &[Q1]).await;
    sink.expect(Packet::Publish(Publish {
        retain: true,
        ..publish("history", b"stored", Q1, 1)
    }))
    .await;
    let install = security
        .prepare_replacement(None, Some(b"topic read history\n".to_vec()), Box::default())
        .unwrap();
    install();
    c.register_security(&security).await.unwrap();
    sink.subscribe(&[("history", Q1)], &[Q1]).await;
    sink.ping().await;
    sink.disconnect().await;
    cluster.shutdown().await;
}
