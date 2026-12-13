//! The routing index and deadlines are resident. An offline inbox has a fixed
//! SQL prefix and an append-only local tail until a claim or expiry needs it.
//! A broker's applied position pins those rows while resolving an entry.
use super::{
    Driver, Error, Inbox, Int, ResultDb, State, Worker,
    driver::{Param::Key, Row},
};
use crate::{
    ClusterError,
    inbox::{
        Message,
        rows::{Packet, PublicationId},
    },
    state::rows::{FilterRow, Metadata, Reads, SessionRow},
};
use mqx_codec::{PacketId, QoS};
use openssl::sha::sha256;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
};

type Digest = [u8; 32];
const PAGE: usize = 128;

fn qos(n: i64) -> ResultDb<QoS> {
    match n {
        0 => Ok(QoS::AtMostOnce),
        1 => Ok(QoS::AtLeastOnce),
        2 => Ok(QoS::ExactlyOnce),
        _ => Err(Error::BadRow),
    }
}

fn message(
    row: &mut Row,
    start: usize,
    key: Digest,
    cold: Option<usize>,
) -> ResultDb<Arc<Message>> {
    let attributes = row.data(start + 4)?;
    let (id, source, properties, expires, broker_expires): (u64, _, _, _, _) =
        rmp_serde::from_slice(&attributes)?;
    let value = Message {
        publication_id: PublicationId {
            value: id.into(),
            stored: cold.map(|n| Box::new((key, n))),
        },
        source,
        topic: row.text(start)?.into(),
        qos: qos(row.number(start + 1)?)?,
        retain: row.number(start + 2)? != 0,
        payload: if cold.is_some() {
            Default::default()
        } else {
            row.data(start + 3)?.into()
        },
        properties: if cold.is_some() {
            Vec::new()
        } else {
            properties
        },
        expires,
        broker_expires,
    };
    if cold.is_none() && value.sql_key(&attributes) != key {
        return Err(Error::BadRow);
    }
    Ok(Arc::new(value))
}

impl Driver {
    fn limit(&self, n: usize) -> String {
        if matches!(self, Self::Oracle(_)) {
            format!("FETCH FIRST {n} ROWS ONLY")
        } else {
            format!("LIMIT {n}")
        }
    }

    // Keyset paging avoids rereading OFFSET rows. Never scan messages in
    // isolation: a delivery or retained slot supplies the exact content key.
    async fn index_page(
        &mut self,
        query: &str,
        column: &str,
        after: Option<Digest>,
    ) -> ResultDb<Vec<Row>> {
        let (where_clause, params) = match after {
            None => (String::new(), vec![]),
            Some(key) => (format!("WHERE {column}>?"), vec![Key(Some(key))]),
        };
        self.query(
            &format!(
                "{query} {where_clause} ORDER BY {column} {}",
                self.limit(PAGE)
            ),
            params,
        )
        .await
    }

    async fn packets(
        &mut self,
        key: Digest,
        mut count: usize,
        mut add: impl FnMut(Packet<'_>) -> Result<(), ClusterError>,
    ) -> ResultDb<()> {
        let mut last = -1;
        while count != 0 {
            let n = count.min(16);
            let sql = format!("SELECT d.seq_no,d.queue_kind,d.packet_id,d.qos,d.phase,d.duplicate_flag,d.message_key,d.attributes,
                m.topic,m.qos,m.retain_flag,m.payload,m.attributes FROM {{db}}deliveries d
                LEFT JOIN {{db}}messages m ON d.message_key=m.message_key
                WHERE d.client_key=? AND d.seq_no>? ORDER BY d.seq_no {}", self.limit(n));
            let rows = self.query(&sql, vec![Key(Some(key)), Int(last)]).await?;
            if rows.len() != n {
                return Err(Error::BadRow);
            }
            for mut row in rows {
                last = row.number(0)?;
                let value = if let Some(bytes) = row.bytes(6)? {
                    Some(message(
                        &mut row,
                        8,
                        bytes.try_into().map_err(|_| Error::BadRow)?,
                        None,
                    )?)
                } else {
                    None
                };
                add(Packet {
                    kind: &row.text(1)?,
                    id: PacketId::new(row.number(2)?.try_into().map_err(|_| Error::BadRow)?),
                    qos: qos(row.number(3)?)?,
                    phase: &row.text(4)?,
                    duplicate: row.number(5)? != 0,
                    message: value,
                    attributes: row.data(7)?,
                })?;
            }
            count -= n;
        }
        Ok(())
    }

    async fn publications(&mut self, keys: &[Digest]) -> ResultDb<Vec<Arc<Message>>> {
        let placeholders = vec!["?"; keys.len()].join(",");
        let sql = format!(
            "SELECT message_key,topic,qos,retain_flag,payload,attributes FROM {{db}}messages WHERE message_key IN ({placeholders})"
        );
        let rows = self
            .query(&sql, keys.iter().map(|&k| Key(Some(k))).collect())
            .await?;
        if rows.len() != keys.len() {
            return Err(Error::BadRow);
        }
        rows.into_iter()
            .map(|mut row| {
                let key = row.key(0)?;
                message(&mut row, 1, key, None)
            })
            .collect()
    }

    pub(super) async fn load_rows(&mut self, pos: u64, mut meta: Row) -> ResultDb<State> {
        let mut state = State::default();
        let mut after = None;
        loop {
            let rows = self.index_page("SELECT client_key,client_id,epoch,owner_node,persistent,expires_at,delivery_count,attributes FROM {db}sessions", "client_key", after).await?;
            if rows.is_empty() {
                break;
            }
            let mut clients = HashMap::with_capacity(rows.len());
            for mut row in rows {
                let key = row.key(0)?;
                after = Some(key);
                let client_id: Arc<str> = row.text(1)?.into();
                if sha256(client_id.as_bytes()) != key {
                    return Err(Error::BadRow);
                }
                let count = row.number(6)?;
                state.load_session(SessionRow {
                    client_id: client_id.clone(),
                    epoch: row.number(2)? as u64,
                    owner_node: row.number(3)? as u64,
                    persistent: row.number(4)? != 0,
                    expires_at: row.number(5)? as u64,
                    attributes: row.data(7)?,
                })?;
                let count: usize = count.try_into().map_err(|_| Error::BadRow)?;
                let parked = state.parked_rows(&client_id);
                if parked == 0 {
                    self.packets(key, count, |packet| state.load_packet(&client_id, packet))
                        .await?;
                } else if parked != count {
                    return Err(Error::BadRow);
                }
                clients.insert(key, client_id);
            }
            let placeholders = vec!["?"; clients.len()].join(",");
            let filters = format!(
                "SELECT client_key,topic_filter,sub_order,qos,bridge,no_local,retain_as_published,identifier FROM {{db}}subscriptions WHERE client_key IN ({placeholders})"
            );
            for mut row in self
                .query(
                    &filters,
                    clients.keys().map(|&key| Key(Some(key))).collect(),
                )
                .await?
            {
                let client = clients.get(&row.key(0)?).ok_or(Error::BadRow)?;
                state.load_filter(
                    client,
                    FilterRow {
                        filter: row.text(1)?.into(),
                        order: row.number(2)? as u64,
                        qos: qos(row.number(3)?)?,
                        bridge: row.number(4)? != 0,
                        no_local: row.number(5)? != 0,
                        retain_as_published: row.number(6)? != 0,
                        identifier: row.number(7)?.try_into().map_err(|_| Error::BadRow)?,
                    },
                )?;
            }
            if clients.len() < PAGE {
                break;
            }
        }
        let mut retained = Vec::new();
        let mut system = Vec::new();
        let length = match self {
            Self::Postgres(_) => "octet_length(m.payload)::bigint",
            Self::Mysql(_) => "OCTET_LENGTH(m.payload)",
            Self::Oracle(_) => "DBMS_LOB.GETLENGTH(m.payload)",
        };
        let query = format!("SELECT r.topic_key,r.topic,r.message_key,r.path_order,m.topic,m.qos,m.retain_flag,{length},m.attributes
            FROM {{db}}retained_messages r JOIN {{db}}messages m ON r.message_key=m.message_key");
        after = None;
        loop {
            let rows = self.index_page(&query, "r.topic_key", after).await?;
            let more = rows.len() == PAGE;
            for mut row in rows {
                let topic = row.text(1)?;
                let key = row.key(2)?;
                let length = row.number(7)?.try_into().map_err(|_| Error::BadRow)?;
                let value = message(&mut row, 4, key, Some(length))?;
                if topic.starts_with("$SYS/") {
                    system.push(key);
                }
                let digest = row.key(0)?;
                if digest != sha256(topic.as_bytes()) || topic != value.topic.as_ref() {
                    return Err(Error::BadRow);
                }
                after = Some(digest);
                let path: Vec<u64> = rmp_serde::from_slice(&row.data(3)?)?;
                retained.push((path, value));
            }
            if !more {
                break;
            }
        }
        retained.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for (path, value) in retained {
            state.load_retained(&path, &value)?;
        }
        // A system value can be renewed in place, unlike ordinary retained
        // topics. Read the small system tree together, not once per topic.
        for keys in system.chunks(PAGE) {
            for value in self.publications(keys).await? {
                state.exchange_retained(value).ok_or(Error::BadRow)?;
            }
        }
        state.load_metadata(
            pos,
            Metadata {
                runtime: meta.data(1)?,
                security: meta.data(2)?,
                telemetry: meta.data(3)?,
                iot: meta.data(4)?,
            },
        )?;
        Ok(state)
    }
}

impl Worker {
    pub(super) async fn load_inbox(&mut self, id: &str, count: usize) -> ResultDb<()> {
        let mut prefix = Inbox::default();
        self.client
            .packets(sha256(id.as_bytes()), count, |packet| {
                prefix.restore_packet(packet)
            })
            .await?;
        self.view.machine.write().unwrap().state.thaw(id, prefix)?;
        self.view.fetches.fetch_add(count as u64, Ordering::Relaxed);
        Ok(())
    }

    pub(super) async fn load_demand(&mut self, reads: Reads) -> ResultDb<Vec<Arc<Message>>> {
        for (id, count) in reads.clients {
            self.load_inbox(&id, count).await?;
        }
        let mut restore = Vec::with_capacity(reads.messages.len());
        let mut messages = reads.messages.into_iter().peekable();
        while messages.peek().is_some() {
            let mut keys = Vec::new();
            let mut bytes = 0;
            while keys.len() < PAGE
                && bytes < 1024 * 1024
                && let Some((key, size)) = messages.next()
            {
                keys.push(key);
                bytes += size;
            }
            let loaded = self.client.publications(&keys).await?;
            let mut machine = self.view.machine.write().unwrap();
            for value in loaded {
                let header = machine
                    .state
                    .exchange_retained(value)
                    .ok_or(Error::BadRow)?;
                restore.push(header);
            }
            self.view
                .fetches
                .fetch_add(keys.len() as u64, Ordering::Relaxed);
        }
        Ok(restore)
    }
}
