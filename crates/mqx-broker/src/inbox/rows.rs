//! SQL inbox rows preserve the packet-id reservations and both MQTT QoS 2
//! handshakes. Standalone persistence deliberately uses different reconnect rules.
use super::*;
use crate::ClusterError;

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
    pub(crate) fn cursor(&self) -> Cursor {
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
        }
    }

    pub(crate) fn from_cursor(c: Cursor) -> Self {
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
            ..Self::default()
        }
    }

    pub(crate) fn packets(
        &self,
        rows: &mut Vec<Packet<'static>>,
    ) -> Result<(), rmp_serde::encode::Error> {
        rows.reserve(self.in_flight.len() + self.queued.len() + self.incoming.len());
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
        if self.next_unsent > self.in_flight.len() {
            return Err(ClusterError::Restore(
                "missing in-flight MQTT delivery".into(),
            ));
        }
        Ok(())
    }
}
