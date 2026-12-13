//! SQL inbox rows preserve the packet-id reservations and both MQTT QoS 2
//! handshakes. Standalone persistence deliberately uses different reconnect rules.
use super::*;
use crate::ClusterError;
use std::sync::OnceLock;

#[derive(Debug, Default, Clone)]
pub(crate) struct PublicationId {
    pub(crate) value: OnceLock<u64>,
    // Only SQL-backed publications need a content key. Its presence says
    // nothing about whether the transaction that first used it committed.
    sql: OnceLock<Box<ContentKey>>,
}

#[derive(Debug, Clone)]
struct ContentKey {
    digest: [u8; 32],
    // Only a retained header can have a non-resident body.
    cold_len: Option<usize>,
}

impl PublicationId {
    pub(crate) fn recovered(value: u64, digest: [u8; 32], cold_len: Option<usize>) -> Self {
        Self {
            value: value.into(),
            sql: Box::new(ContentKey { digest, cold_len }).into(),
        }
    }

    pub(crate) fn cold(&self) -> Option<(&[u8; 32], usize)> {
        let key = self.sql.get()?;
        Some((&key.digest, key.cold_len?))
    }

    pub(crate) fn invalidate(&mut self) {
        self.sql.take();
    }
}

impl PartialEq for PublicationId {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value && self.cold() == other.cold()
    }
}
impl Eq for PublicationId {}

impl Message {
    pub(crate) fn payload_len(&self) -> usize {
        self.publication_id
            .cold()
            .map_or(self.payload.len(), |(_, size)| size)
    }

    // Reuse the first encoding for INSERT. Subsequent checkpoints can
    // compare a delivery's key without reading or encoding its contents.
    pub(crate) fn projection_key(
        &self,
    ) -> Result<([u8; 32], Option<Vec<u8>>), rmp_serde::encode::Error> {
        if let Some(key) = self.publication_id.sql.get() {
            return Ok((key.digest, None));
        }
        let attributes = self.sql_attributes()?;
        let digest = self.sql_key(&attributes);
        self.publication_id.sql.get_or_init(|| {
            Box::new(ContentKey {
                digest,
                cold_len: None,
            })
        });
        Ok((digest, Some(attributes)))
    }

    pub(crate) fn park_payload(&mut self) -> Result<(), rmp_serde::encode::Error> {
        self.projection_key()?;
        self.publication_id.sql.get_mut().unwrap().cold_len = Some(self.payload.len());
        self.payload = Default::default();
        self.properties = Vec::new();
        Ok(())
    }

    pub(crate) fn sql_attributes(&self) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(&(
            self.publication_id
                .value
                .get()
                .expect("identified SQL message"),
            &self.source,
            &self.properties,
            self.expires,
            self.broker_expires,
        ))
    }

    pub(crate) fn sql_key(&self, attributes: &[u8]) -> [u8; 32] {
        let mut hash = openssl::sha::Sha256::new();
        hash.update(&[self.qos as u8, u8::from(self.retain)]);
        hash.update(&(self.topic.len() as u64).to_be_bytes());
        hash.update(self.topic.as_bytes());
        hash.update(&(attributes.len() as u64).to_be_bytes());
        hash.update(attributes);
        hash.update(&self.payload);
        hash.finish()
    }
}

// A disconnected inbox is append-only until CONNECT or a due expiry tick.
// Keep its admission counters and compressed MID runs, not the deliveries.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Parked {
    rows: usize,
    bytes: u64,
    pub(super) queued: usize,
    pub(super) queued_bytes: usize,
    pub(super) has_payload: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Cursor {
    last_mid: u16,
    last_delivered: Option<DedupId>,
    next_unsent: usize,
    dropped: bool,
    incoming_slots: usize,
    receive_maximum: Option<u16>,
    send_used: usize,
    bridge_receive_maximum: Option<u16>,
    expiry: Option<Duration>,
    bridge_mids: BTreeSet<PacketId>,
    parked: Option<(Box<Parked>, MidRuns)>,
}

pub(crate) struct Packet<'a> {
    pub kind: &'a str,
    pub phase: &'a str,
    pub id: Option<PacketId>,
    pub duplicate: bool,
    pub qos: QoS,
    pub message: Option<Arc<Message>>,
    pub attributes: Vec<u8>,
}

impl Packet<'_> {
    pub(crate) fn delivery(self) -> Result<Option<Delivery>, ClusterError> {
        let (retain, dedup_id, subscription_identifier) =
            rmp_serde::from_slice(&self.attributes)
                .map_err(|err| ClusterError::Restore(err.to_string()))?;
        Ok(self.message.map(|message| Delivery {
            message,
            qos: self.qos,
            retain,
            dedup_id,
            subscription_identifier,
        }))
    }
}

impl Inbox {
    pub(crate) fn resident_usage(&self) -> (usize, u64) {
        (
            self.outgoing_count() + self.incoming.len(),
            self.queue_stats.bytes as u64
                + self.flight_stats.bytes as u64
                + self.incoming_bytes as u64,
        )
    }

    pub(crate) fn parked_usage(&self) -> (usize, u64) {
        self.parked.as_deref().map_or((0, 0), |p| (p.rows, p.bytes))
    }

    pub(crate) fn parked_rows(&self) -> usize {
        self.parked.as_deref().map_or(0, |p| p.rows)
    }

    fn summary(&self) -> Option<Box<Parked>> {
        let (resident, size) = self.resident_usage();
        let (parked, stored) = self.parked_usage();
        let rows = resident + parked;
        let bytes = size + stored;
        (rows != 0).then(|| {
            Box::new(Parked {
                rows,
                bytes,
                queued: self.queue_stats.count + self.parked.as_ref().map_or(0, |p| p.queued),
                queued_bytes: self.queue_stats.bytes
                    + self.parked.as_ref().map_or(0, |p| p.queued_bytes),
                has_payload: self.next_expiry().is_some(),
            })
        })
    }

    pub(crate) fn park(&mut self) {
        let Some(summary) = self.summary() else {
            return;
        };
        self.parked = Some(summary);
        self.queued = VecDeque::new();
        self.in_flight = VecDeque::new();
        self.incoming.clear();
        self.incoming_bytes = 0;
        self.payloadless = 0;
        self.queue_stats = Counters::default();
        self.flight_stats = Counters::default();
        self.flight_positions = QueuePositions::default();
        self.queue_positions = QueuePositions::default();
    }

    pub(crate) fn thaw(&mut self, mut prefix: Inbox) -> Result<(), ClusterError> {
        let summary = self.parked.take().expect("planned offline inbox");
        if prefix.summary().as_deref().is_none_or(|loaded| {
            loaded.rows != summary.rows
                || loaded.bytes != summary.bytes
                || loaded.queued != summary.queued
                || loaded.queued_bytes != summary.queued_bytes
        }) {
            return Err(ClusterError::Restore(
                "incomplete offline delivery prefix".into(),
            ));
        }
        prefix.queued.append(&mut self.queued);
        self.queued = prefix.queued;
        self.in_flight = prefix.in_flight;
        self.incoming = prefix.incoming;
        self.incoming_bytes = prefix.incoming_bytes;
        self.payloadless = prefix.payloadless;
        self.flight_stats = prefix.flight_stats;
        self.queue_stats.count += prefix.queue_stats.count;
        self.queue_stats.bytes += prefix.queue_stats.bytes;
        self.queue_stats.qos_count += prefix.queue_stats.qos_count;
        self.queue_stats.qos_bytes += prefix.queue_stats.qos_bytes;
        let mids = std::mem::take(&mut self.occupied_mids);
        self.restore_mids();
        if self.occupied_mids != mids {
            return Err(ClusterError::Restore(
                "inconsistent offline packet IDs".into(),
            ));
        }
        self.validate_cursor()
    }

    pub(crate) fn cursor(&self, park: bool) -> Cursor {
        Cursor {
            last_mid: self.last_mid,
            last_delivered: self.last_delivered,
            next_unsent: self.next_unsent,
            dropped: self.dropped,
            incoming_slots: self.incoming_slots,
            receive_maximum: self.receive_maximum,
            send_used: self.send_used,
            bridge_receive_maximum: self.bridge_receive_maximum,
            expiry: self.expiry,
            bridge_mids: self.bridge_mids.clone(),
            parked: if park {
                self.summary().map(|p| (p, self.occupied_mids.clone()))
            } else {
                None
            },
        }
    }

    pub(crate) fn from_cursor(c: Cursor) -> Self {
        let (parked, occupied_mids) = c
            .parked
            .map_or_else(Default::default, |(p, mids)| (Some(p), mids));
        Self {
            last_mid: c.last_mid,
            last_delivered: c.last_delivered,
            next_unsent: c.next_unsent,
            dropped: c.dropped,
            incoming_slots: c.incoming_slots,
            receive_maximum: c.receive_maximum,
            send_used: c.send_used,
            bridge_receive_maximum: c.bridge_receive_maximum,
            expiry: c.expiry,
            bridge_mids: c.bridge_mids,
            parked,
            occupied_mids,
            ..Self::default()
        }
    }

    pub(crate) fn packets(
        &self,
        rows: &mut Vec<Packet<'static>>,
    ) -> Result<(), rmp_serde::encode::Error> {
        rows.reserve(self.in_flight.len() + self.queued.len() + self.incoming.len());
        // Keep incoming handshakes ahead of the append-only offline tail.
        for (&id, entry) in &self.incoming {
            rows.push(Packet {
                kind: "incoming",
                id: Some(id),
                phase: "await_pubrel",
                qos: QoS::ExactlyOnce,
                duplicate: entry.repeated,
                message: entry.message.clone(),
                attributes: vec![],
            });
        }
        for (kind, entries) in [("inflight", &self.in_flight), ("queued", &self.queued)] {
            for entry in entries {
                let delivery = entry.delivery.as_ref();
                let attributes = delivery.map_or((false, None, 0), |d| {
                    (d.retain, d.dedup_id, d.subscription_identifier)
                });
                rows.push(Packet {
                    kind,
                    id: entry.id,
                    qos: entry.qos(),
                    duplicate: entry.dup,
                    phase: match entry.phase {
                        Phase::Publish => "publish",
                        Phase::AwaitAck => "await_puback",
                        Phase::AwaitRec => "await_pubrec",
                        Phase::Release => "pubrel",
                        Phase::AwaitComp => "await_pubcomp",
                    },
                    message: delivery.map(|d| d.message.clone()),
                    attributes: rmp_serde::to_vec(&attributes)?,
                });
            }
        }
        Ok(())
    }

    pub(crate) fn restore_packet(&mut self, row: Packet<'_>) -> Result<(), ClusterError> {
        let invalid = || ClusterError::Restore("invalid MQTT delivery row".into());
        if row.kind == "incoming" {
            let id = row.id.ok_or_else(invalid)?;
            if row.phase != "await_pubrel" || row.qos != QoS::ExactlyOnce {
                return Err(invalid());
            }
            if let Some(msg) = &row.message {
                self.incoming_bytes += msg.payload.len();
            } else {
                self.payloadless += 1;
            }
            if self
                .incoming
                .insert(
                    id,
                    Incoming {
                        message: row.message,
                        repeated: row.duplicate,
                    },
                )
                .is_some()
            {
                return Err(invalid());
            }
            return Ok(());
        }
        let kind = row.kind;
        let entry = Outgoing {
            phase: match row.phase {
                "publish" => Phase::Publish,
                "await_puback" => Phase::AwaitAck,
                "await_pubrec" => Phase::AwaitRec,
                "pubrel" => Phase::Release,
                "await_pubcomp" => Phase::AwaitComp,
                _ => return Err(invalid()),
            },
            id: row.id,
            dup: row.duplicate,
            delivery: row.delivery()?,
        };
        self.payloadless += usize::from(entry.delivery.is_none());
        match kind {
            "inflight" => {
                self.flight_stats.change(&entry, true);
                self.in_flight.push_back(entry);
            }
            "queued" => {
                self.queue_stats.change(&entry, true);
                self.queued.push_back(entry);
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    pub(crate) fn validate_cursor(&self) -> Result<(), ClusterError> {
        if self.parked.is_none() && self.next_unsent > self.in_flight.len() {
            return Err(ClusterError::Restore(
                "missing in-flight MQTT delivery".into(),
            ));
        }
        Ok(())
    }
}
