//! The routing index and deadlines are resident. An offline inbox has a fixed
//! SQL prefix and an append-only local tail until a claim or expiry needs it.
//! A broker's applied position pins those rows while resolving an entry.
use super::{
    Driver, Error, Inbox, Int, Publisher, ResultDb, State, VerdictRequest, Worker,
    driver::{Param, Param::Key, Row},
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
    time::Duration,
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
    pub(super) fn limit(&self, n: usize) -> String {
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
            // Oracle 19c requires distinct result names with FETCH FIRST.
            let sql = format!("SELECT d.seq_no,d.queue_kind,d.packet_id,d.qos AS delivery_qos,d.phase,d.duplicate_flag,d.message_key,d.attributes AS delivery_attributes,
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

    // Both ordered child tables start with client_key. PostgreSQL can seek
    // by row value; MySQL/MariaDB and Oracle 19c use the expanded range.
    pub(super) fn after_child(
        &self,
        column: &str,
        key: Digest,
        n: i64,
        args: &mut Vec<Param>,
    ) -> String {
        args.push(Key(Some(key)));
        if matches!(self, Self::Postgres(_)) {
            args.push(Int(n));
            format!("AND (client_key,{column})>(?,?)")
        } else {
            args.extend([Key(Some(key)), Int(n)]);
            format!("AND (client_key>? OR (client_key=? AND {column}>?))")
        }
    }

    // Page the composite PK too: a page of 128 sessions can have many
    // thousands of filters. A client can span multiple filter pages.
    async fn load_filters(
        &mut self,
        state: &mut State,
        clients: &HashMap<Digest, Arc<str>>,
        mut first: Digest,
        end: Digest,
    ) -> ResultDb<()> {
        let mut order = None;
        loop {
            let mut args = vec![Key(Some(end))];
            let lower = match order {
                None => {
                    args.push(Key(Some(first)));
                    "AND client_key>=?".into()
                }
                Some(n) => self.after_child("sub_order", first, n, &mut args),
            };
            let sql = format!(
                "SELECT client_key,topic_filter,sub_order,qos,bridge,no_local,retain_as_published,identifier
                 FROM {{db}}subscriptions WHERE client_key<=? {lower} ORDER BY client_key,sub_order {}",
                self.limit(PAGE)
            );
            let rows = self.query(&sql, args).await?;
            let more = rows.len() == PAGE;
            for mut row in rows {
                first = row.key(0)?;
                let n = row.number(2)?;
                order = Some(n);
                let client = clients.get(&first).ok_or(Error::BadRow)?;
                state.load_filter(
                    client,
                    FilterRow {
                        filter: row.text(1)?.into(),
                        order: n as u64,
                        qos: qos(row.number(3)?)?,
                        bridge: row.number(4)? != 0,
                        no_local: row.number(5)? != 0,
                        retain_as_published: row.number(6)? != 0,
                        identifier: row.number(7)?.try_into().map_err(|_| Error::BadRow)?,
                    },
                )?;
            }
            if !more {
                return Ok(());
            }
        }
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
            let mut first = None;
            for mut row in rows {
                let key = row.key(0)?;
                first.get_or_insert(key);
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
            self.load_filters(&mut state, &clients, first.unwrap(), after.unwrap())
                .await?;
            if clients.len() < PAGE {
                break;
            }
        }
        let mut system = Vec::new();
        let length = match self {
            Self::Postgres(_) => "octet_length(m.payload)::bigint",
            Self::Mysql(_) => "OCTET_LENGTH(m.payload)",
            Self::Oracle(_) => "DBMS_LOB.GETLENGTH(m.payload)",
        };
        after = None;
        loop {
            // Limit the driving table before the join. In particular, don't
            // repeat a scan of all publication bodies for every retained page.
            let (lower, args) = match after {
                None => ("", vec![]),
                Some(key) => ("WHERE topic_key>?", vec![Key(Some(key))]),
            };
            let query = format!("SELECT r.topic_key,r.topic AS retained_topic,r.message_key,r.path_order,m.topic,m.qos,m.retain_flag,{length},m.attributes
                FROM (SELECT topic_key,topic,message_key,path_order FROM {{db}}retained_messages {lower} ORDER BY topic_key {}) r
                LEFT JOIN {{db}}messages m ON r.message_key=m.message_key ORDER BY r.topic_key", self.limit(PAGE));
            let rows = self.query(&query, args).await?;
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
                state.load_retained(&path, &value)?;
            }
            // System publications can be renewed in place. Ordinary values
            // keep only their headers, even during recovery.
            if !system.is_empty() {
                for value in self.publications(&system).await? {
                    state.exchange_retained(value).ok_or(Error::BadRow)?;
                }
                system.clear();
            }
            if !more {
                break;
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
    // A file-ACL session can reconnect on an external listener. The callback
    // needs topics, not bodies, and can be cancelled before a Claim is logged.
    pub(super) async fn resume_checks(
        &mut self,
        publisher: &Publisher,
        now: Duration,
    ) -> ResultDb<Vec<VerdictRequest>> {
        let mut left = {
            let machine = self.view.machine.read().unwrap();
            let Some(inbox) = machine.state.resume_inbox(&publisher.id, now) else {
                return Ok(Vec::new());
            };
            let count = inbox.parked_rows();
            if count == 0 {
                return Ok(machine.state.claim_verdicts(publisher, now));
            }
            count
        };
        let key = sha256(publisher.id.as_bytes());
        let mut requests = Vec::new();
        let mut incoming = Vec::new();
        let mut last = -1;
        while left != 0 {
            let n = left.min(PAGE);
            let sql = format!("SELECT d.seq_no,d.queue_kind,d.message_key,m.topic,m.attributes FROM {{db}}deliveries d
                LEFT JOIN {{db}}messages m ON d.message_key=m.message_key
                WHERE d.client_key=? AND d.seq_no>? ORDER BY d.seq_no {}", self.client.limit(n));
            let rows = self
                .client
                .query(&sql, vec![Key(Some(key)), Int(last)])
                .await?;
            if rows.len() != n {
                return Err(Error::BadRow);
            }
            let machine = self.view.machine.read().unwrap();
            for mut row in rows {
                last = row.number(0)?;
                if row.bytes(2)?.is_none() {
                    continue;
                }
                use serde::de::IgnoredAny;
                let (_, _, _, expires, broker_expires): (IgnoredAny, IgnoredAny, IgnoredAny, _, _) =
                    rmp_serde::from_slice(&row.data(4)?)?;
                if Message::expired_at(expires, broker_expires, now) {
                    continue;
                }
                let writing = row.text(1)? == "incoming";
                machine.state.resume_check(
                    publisher,
                    now,
                    &row.text(3)?,
                    writing,
                    if writing {
                        &mut incoming
                    } else {
                        &mut requests
                    },
                );
            }
            left -= n;
        }
        // visit_acl_topics checks all outgoing messages (including newer,
        // unprojected appends) before checking incoming QoS 2 handshakes.
        let machine = self.view.machine.read().unwrap();
        requests.extend(machine.state.claim_verdicts(publisher, now));
        requests.extend(incoming);
        Ok(requests)
    }

    async fn load_inbox(&mut self, id: &str, count: usize) -> ResultDb<()> {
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

    pub(super) async fn load_demand(&mut self, reads: &mut Reads) -> ResultDb<Vec<Arc<Message>>> {
        for (id, &count) in &reads.clients {
            self.load_inbox(id, count).await?;
        }
        let mut restore = Vec::with_capacity(reads.messages.len());
        let mut messages = std::mem::take(&mut reads.messages).into_iter().peekable();
        let mut keys = Vec::new();
        while messages.peek().is_some() {
            keys.clear();
            let mut bytes = 0;
            while keys.len() < PAGE
                && let Some(&(_, size)) = messages.peek()
                && (keys.is_empty() || bytes + size <= 1024 * 1024)
            {
                keys.push(messages.next().unwrap().0);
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
