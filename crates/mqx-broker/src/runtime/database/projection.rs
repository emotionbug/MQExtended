//! A durable MQTT read model and the journal position it covers. Only the
//! coordinator writes rows. Its row lock fences concurrent handovers without
//! holding the journal writer lock while copying a busy client's queue.
use super::{
    Driver, Error, ResultDb, State, View, Worker,
    driver::{Param, Row},
};
use crate::{
    inbox::{Message, rows::Packet},
    state::rows::{Client, FilterRow, Metadata, SessionRow},
};
use Param::{Data, Int, Key, Label, Text};
use mqx_codec::{PacketId, QoS};
use openssl::sha::{Sha256, sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

type Digest = [u8; 32];
const BATCH: usize = 128;

struct Publication {
    message: Arc<Message>,
    attributes: Vec<u8>,
}

impl Publication {
    fn key(&self) -> Digest {
        let mut hash = Sha256::new();
        let msg = &self.message;
        hash.update(&[msg.qos as u8, u8::from(msg.retain)]);
        hash.update(&(msg.topic.len() as u64).to_be_bytes());
        hash.update(msg.topic.as_bytes());
        hash.update(&(self.attributes.len() as u64).to_be_bytes());
        hash.update(&self.attributes);
        hash.update(&msg.payload);
        hash.finish()
    }
}

// A client header is independent of its subscriptions and its inbox. Never
// delete a live session merely to update it: both child tables cascade.
const SESSIONS: &str =
    "client_key,epoch,owner_node,persistent,expires_at,delivery_count,attributes,client_id";
const FILTERS: &str =
    "client_key,sub_order,topic_filter,qos,bridge,no_local,retain_as_published,identifier";
const PACKETS: &str =
    "client_key,seq_no,queue_kind,packet_id,qos,phase,duplicate_flag,message_key,attributes";
const RETAINED: &str = "topic_key,message_key,path_order,topic";

type Topic = Option<(Vec<u64>, Arc<Message>)>;
struct Capture {
    position: i64,
    applied_count: i64,
    metadata: Metadata,
    clients: Vec<(Digest, Option<Client>)>,
    topics: Vec<(Digest, Topic)>,
}
impl Capture {
    fn read(view: &View, through: i64) -> ResultDb<Option<Self>> {
        let machine = view.machine.read().unwrap();
        let state = &machine.state;
        let position = state.applied as i64;
        if position <= through {
            return Ok(None);
        }
        let mut clients = Vec::new();
        for (id, client) in state.changed_clients(through) {
            clients.push((sha256(id.as_bytes()), client?));
        }
        let topics = state
            .changed_retained(through)
            .map(|(topic, value)| (sha256(topic.as_bytes()), value))
            .collect();
        Ok(Some(Self {
            position,
            applied_count: view
                .applied_count
                .load(std::sync::atomic::Ordering::Relaxed),
            metadata: state.metadata()?,
            clients,
            topics,
        }))
    }
}

#[derive(Default)]
struct Prior {
    header: Option<Row>,
    filters: HashMap<i64, Row>,
    packets: BTreeMap<i64, (Option<Digest>, Row)>,
}

#[derive(Default)]
struct Changes {
    sessions: Vec<[Param; 8]>,
    subscriptions: Vec<[Param; 8]>,
    deliveries: Vec<[Param; 9]>,
    retained: Vec<[Param; 4]>,
    removed_sessions: Vec<Digest>,
    removed_filters: Vec<(Digest, i64)>,
    removed_packets: Vec<(Digest, i64)>,
    removed_topics: Vec<Digest>,
    messages: HashMap<Digest, Publication>,
    obsolete: HashSet<Digest>,
    seen: HashMap<usize, Digest>,
}

impl Changes {
    fn intern(&mut self, message: Arc<Message>) -> ResultDb<Digest> {
        // Each entry in messages holds its Arc until we finish comparing all
        // clients, so the allocation cannot be reused during this pass.
        let ptr = Arc::as_ptr(&message) as usize;
        if let Some(key) = self.seen.get(&ptr) {
            return Ok(*key);
        }
        let id = message.publication_id.get().ok_or(Error::BadRow)?;
        let attributes = rmp_serde::to_vec(&(
            id,
            &message.source,
            &message.properties,
            message.expires,
            message.broker_expires,
        ))?;
        let publication = Publication {
            message,
            attributes,
        };
        let key = publication.key();
        self.messages.entry(key).or_insert(publication);
        self.seen.insert(ptr, key);
        Ok(key)
    }

    fn client(&mut self, key: Digest, client: Option<Client>, mut old: Prior) -> ResultDb<()> {
        let Some(client) = client else {
            if old.header.is_some() {
                self.removed_sessions.push(key);
                self.obsolete
                    .extend(old.packets.into_values().filter_map(|(msg, _)| msg));
            }
            return Ok(());
        };
        let s = client.session;
        let count = client.packets.len() as i64;
        let header = [
            Key(Some(key)),
            Int(s.epoch as i64),
            Int(s.owner_node as i64),
            Int(i64::from(s.persistent)),
            Int(s.expires_at as i64),
            Int(count),
            Data(Some(s.attributes)),
            Text(s.client_id.to_string()),
        ];
        let changed = match old.header {
            Some(mut previous) => !previous.matches(1, &header[1..])?,
            None => true,
        };
        if changed {
            self.sessions.push(header);
        }
        for f in client.filters {
            let order = f.order as i64;
            let filter = [
                Key(Some(key)),
                Int(order),
                Text(f.filter.to_string()),
                Int(f.qos as i64),
                Int(i64::from(f.bridge)),
                Int(i64::from(f.no_local)),
                Int(i64::from(f.retain_as_published)),
                Int(i64::from(f.identifier)),
            ];
            if let Some(mut previous) = old.filters.remove(&order)
                && previous.matches(2, &filter[2..])?
            {
                continue;
            }
            self.subscriptions.push(filter);
        }
        self.removed_filters
            .extend(old.filters.into_keys().map(|order| (key, order)));

        // Use sparse, ordered slots, not Vec indices. A PUBACK removing the
        // front packet must not renumber every other queued delivery. Reuse
        // slots left to right, including repeated copies of a publication.
        let slots = old
            .packets
            .iter()
            .map(|(&n, (msg, _))| (*msg, n))
            .collect::<BTreeSet<_>>();
        let last = old.packets.last_key_value().map_or(-1, |(&n, _)| n);
        let mut next = 0;
        for packet in client.packets {
            let message = packet.message.map(|msg| self.intern(msg)).transpose()?;
            let seq = match slots.range((message, next)..).next() {
                Some(&(k, n)) if k == message => n,
                _ if next > last => next.saturating_add(4095),
                _ => next,
            };
            next = seq.checked_add(1).ok_or(Error::BadRow)?;
            let row = [
                Key(Some(key)),
                Int(seq),
                Label(packet.kind),
                Int(packet.id.map_or(0, |p| i64::from(p.get()))),
                Int(packet.qos as i64),
                Label(packet.phase),
                Int(i64::from(packet.duplicate)),
                Key(message),
                Data(Some(packet.attributes)),
            ];
            if let Some((old_key, mut previous)) = old.packets.remove(&seq) {
                if old_key != message {
                    self.obsolete.extend(old_key);
                } else if previous.matches(2, &row[2..7])? && previous.matches(8, &row[8..])? {
                    continue;
                }
            }
            self.deliveries.push(row);
        }
        for (seq, (msg, _)) in old.packets {
            self.removed_packets.push((key, seq));
            self.obsolete.extend(msg);
        }
        Ok(())
    }
}

impl Row {
    // The digest keys and order columns were already consumed by the lookup.
    fn matches(&mut self, start: usize, fields: &[Param]) -> ResultDb<bool> {
        for (col, field) in (start..).zip(fields) {
            let same = match field {
                Int(n) => self.number(col)? == *n,
                Text(s) => self.text(col)? == *s,
                Label(s) => self.text(col)? == *s,
                Data(bytes) => self.bytes(col)? == *bytes,
                _ => unreachable!("keys are compared separately"),
            };
            if !same {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
fn qos(n: i64) -> ResultDb<QoS> {
    match n {
        0 => Ok(QoS::AtMostOnce),
        1 => Ok(QoS::AtLeastOnce),
        2 => Ok(QoS::ExactlyOnce),
        _ => Err(Error::BadRow),
    }
}

fn bind_keys(keys: &[Digest]) -> Vec<Param> {
    keys.iter().map(|k| Key(Some(*k))).collect()
}

fn markers(n: usize) -> String {
    let mut sql = String::with_capacity(n * 2);
    sql.push('?');
    for _ in 1..n {
        sql.push_str(",?");
    }
    sql
}

impl Driver {
    pub(super) async fn insert_rows<const N: usize>(
        &mut self,
        table: &str,
        rows: Vec<[Param; N]>,
    ) -> ResultDb<()> {
        self.bulk_insert(table, rows, "").await
    }

    // The primary key is the leading column(s). Column names and table names
    // come only from the constants above; all client input stays in binds.
    async fn merge_rows<const N: usize>(
        &mut self,
        table: &str,
        columns: &str,
        keys: usize,
        rows: Vec<[Param; N]>,
    ) -> ResultDb<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let names: Vec<_> = columns.split(',').collect();
        debug_assert_eq!(names.len(), N);
        let update = &names[keys..];
        let suffix = match self {
            Self::Postgres(_) => {
                let assignments = update
                    .iter()
                    .map(|c| format!("{c}=EXCLUDED.{c}"))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    " ON CONFLICT ({}) DO UPDATE SET {assignments}",
                    names[..keys].join(",")
                )
            }
            Self::Mysql(_) => {
                let assignments = update
                    .iter()
                    .map(|c| format!("{c}=VALUES({c})"))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(" ON DUPLICATE KEY UPDATE {assignments}")
            }
            Self::Oracle(_) => {
                let source = names
                    .iter()
                    .map(|c| format!("? AS {c}"))
                    .collect::<Vec<_>>()
                    .join(",");
                let condition = names[..keys]
                    .iter()
                    .map(|c| format!("t.{c}=s.{c}"))
                    .collect::<Vec<_>>()
                    .join(" AND ");
                let assignments = update
                    .iter()
                    .map(|c| format!("t.{c}=s.{c}"))
                    .collect::<Vec<_>>()
                    .join(",");
                let values = names
                    .iter()
                    .map(|c| format!("s.{c}"))
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!("MERGE INTO {{db}}{table} t USING (SELECT {source} FROM dual) s ON ({condition})
                    WHEN MATCHED THEN UPDATE SET {assignments}
                    WHEN NOT MATCHED THEN INSERT ({columns}) VALUES ({values})");
                for row in rows {
                    self.exec(&sql, row.into()).await?;
                }
                return Ok(());
            }
        };
        self.bulk_insert(&format!("{table} ({columns})"), rows, &suffix)
            .await
    }

    async fn bulk_insert<const N: usize>(
        &mut self,
        table: &str,
        rows: Vec<[Param; N]>,
        suffix: &str,
    ) -> ResultDb<()> {
        if rows.is_empty() {
            return Ok(());
        }
        // Oracle before 23c has no multi-row VALUES. Only fixed identifiers and
        // bind markers go into SQL. MQTT strings and payloads are parameters.
        let limit = if matches!(self, Self::Oracle(_)) {
            1
        } else {
            BATCH
        };
        let markers = format!("({})", ["?"; N].join(","));
        let mut rows = rows.into_iter();
        while rows.len() != 0 {
            let count = rows.len().min(limit);
            let values = std::iter::repeat_n(markers.as_str(), count)
                .collect::<Vec<_>>()
                .join(",");
            self.exec(
                &format!("INSERT INTO {{db}}{table} VALUES {values}{suffix}"),
                rows.by_ref().take(count).flatten().collect(),
            )
            .await?;
        }
        Ok(())
    }

    async fn remove_rows(&mut self, table: &str, column: &str, keys: &[Digest]) -> ResultDb<()> {
        for batch in keys.chunks(BATCH) {
            self.exec(
                &format!(
                    "DELETE FROM {{db}}{table} WHERE {column} IN ({})",
                    markers(batch.len())
                ),
                bind_keys(batch),
            )
            .await?;
        }
        Ok(())
    }

    async fn remove_children(
        &mut self,
        table: &str,
        column: &str,
        removed: &[(Digest, i64)],
    ) -> ResultDb<()> {
        for batch in removed.chunks(BATCH) {
            let pairs = vec!["(?,?)"; batch.len()].join(",");
            let params = batch
                .iter()
                .flat_map(|(key, n)| [Key(Some(*key)), Int(*n)])
                .collect();
            self.exec(
                &format!("DELETE FROM {{db}}{table} WHERE (client_key,{column}) IN ({pairs})"),
                params,
            )
            .await?;
        }
        Ok(())
    }

    // Compare against the committed cursor, not a local cache that could be
    // stale after a coordinator handoff. Never read payloads for comparison.
    async fn prior_clients(&mut self, keys: &[Digest]) -> ResultDb<HashMap<Digest, Prior>> {
        let mut clients = HashMap::<Digest, Prior>::new();
        let condition = format!("WHERE client_key IN ({})", markers(keys.len()));
        for mut row in self
            .query(
                &format!("SELECT {SESSIONS} FROM {{db}}sessions {condition}"),
                bind_keys(keys),
            )
            .await?
        {
            let key = row.key(0)?;
            clients.entry(key).or_default().header = Some(row);
        }
        if clients.is_empty() {
            return Ok(clients);
        }
        for mut row in self
            .query(
                &format!("SELECT {FILTERS} FROM {{db}}subscriptions {condition}"),
                bind_keys(keys),
            )
            .await?
        {
            let client = clients.get_mut(&row.key(0)?).ok_or(Error::BadRow)?;
            client.filters.insert(row.number(1)?, row);
        }
        for mut row in self
            .query(
                &format!("SELECT {PACKETS} FROM {{db}}deliveries {condition}"),
                bind_keys(keys),
            )
            .await?
        {
            let client = clients.get_mut(&row.key(0)?).ok_or(Error::BadRow)?;
            let msg = row
                .bytes(7)?
                .map(|v| v.try_into().map_err(|_| Error::BadRow))
                .transpose()?;
            client.packets.insert(row.number(1)?, (msg, row));
        }
        Ok(clients)
    }

    async fn changes(&mut self, capture: Capture, through: i64) -> ResultDb<()> {
        let Capture {
            position: pos,
            applied_count,
            metadata,
            clients,
            topics,
        } = capture;
        let mut rows = Changes::default();
        let mut clients = clients.into_iter();
        while clients.len() != 0 {
            let n = clients.len().min(BATCH);
            let mut prior = if through == 0 {
                HashMap::new()
            } else {
                let keys = clients.as_slice()[..n]
                    .iter()
                    .map(|(k, _)| *k)
                    .collect::<Vec<_>>();
                self.prior_clients(&keys).await?
            };
            for (key, client) in clients.by_ref().take(n) {
                rows.client(key, client, prior.remove(&key).unwrap_or_default())?;
            }
        }
        let mut topics = topics.into_iter();
        while topics.len() != 0 {
            let n = topics.len().min(BATCH);
            let mut prior = HashMap::new();
            if through != 0 {
                let keys = topics.as_slice()[..n]
                    .iter()
                    .map(|(k, _)| *k)
                    .collect::<Vec<_>>();
                let sql = format!(
                    "SELECT topic_key,message_key,path_order FROM {{db}}retained_messages WHERE topic_key IN ({})",
                    markers(n)
                );
                for mut row in self.query(&sql, bind_keys(&keys)).await? {
                    prior.insert(row.key(0)?, (row.key(1)?, row.data(2)?));
                }
            }
            for (key, topic) in topics.by_ref().take(n) {
                let old = prior.remove(&key);
                if let Some((path, msg)) = topic {
                    let path = rmp_serde::to_vec(&path)?;
                    let topic = msg.topic.to_string();
                    let message = rows.intern(msg)?;
                    if let Some((prev, order)) = old {
                        if prev == message && path == order {
                            continue;
                        }
                        rows.obsolete.insert(prev);
                    }
                    rows.retained.push([
                        Key(Some(key)),
                        Key(Some(message)),
                        Data(Some(path)),
                        Text(topic),
                    ]);
                } else if let Some((prev, _)) = old {
                    rows.obsolete.insert(prev);
                    rows.removed_topics.push(key);
                }
            }
        }
        drop(rows.seen);
        let mut obsolete = rows.obsolete;
        obsolete.retain(|k| !rows.messages.contains_key(k));
        self.remove_rows("sessions", "client_key", &rows.removed_sessions)
            .await?;
        self.remove_rows("retained_messages", "topic_key", &rows.removed_topics)
            .await?;
        self.remove_children("subscriptions", "sub_order", &rows.removed_filters)
            .await?;
        self.remove_children("deliveries", "seq_no", &rows.removed_packets)
            .await?;
        // Existing data can be shared with unchanged sessions and retained topics.
        let keys = rows.messages.keys().copied().collect::<Vec<_>>();
        for batch in keys.chunks(BATCH) {
            let markers = markers(batch.len());
            let sql =
                format!("SELECT message_key FROM {{db}}messages WHERE message_key IN ({markers})");
            for mut row in self.query(&sql, bind_keys(batch)).await? {
                rows.messages.remove(&row.key(0)?);
            }
        }
        let mut publications = Vec::new();
        let mut size = 0;
        const MESSAGES: &str = "messages (message_key,topic,qos,retain_flag,payload,attributes)";
        for (key, publication) in rows.messages {
            let msg = publication.message;
            let bytes = msg.payload.len() + msg.topic.len() + publication.attributes.len();
            if !publications.is_empty()
                && (size + bytes > 1024 * 1024 || publications.len() == BATCH)
            {
                self.insert_rows(MESSAGES, std::mem::take(&mut publications))
                    .await?;
                size = 0;
            }
            size += bytes;
            publications.push([
                Key(Some(key)),
                Text(msg.topic.to_string()),
                Int(msg.qos as i64),
                Int(i64::from(msg.retain)),
                Data(Some(msg.payload.to_vec())),
                Data(Some(publication.attributes)),
            ]);
        }
        self.insert_rows(MESSAGES, publications).await?;
        self.merge_rows("sessions", SESSIONS, 1, rows.sessions)
            .await?;
        self.merge_rows("subscriptions", FILTERS, 2, rows.subscriptions)
            .await?;
        self.merge_rows("deliveries", PACKETS, 2, rows.deliveries)
            .await?;
        self.merge_rows("retained_messages", RETAINED, 1, rows.retained)
            .await?;
        for batch in obsolete.into_iter().collect::<Vec<_>>().chunks(BATCH) {
            let markers = markers(batch.len());
            self.exec(&format!("DELETE FROM {{db}}messages WHERE message_key IN ({markers})
                AND NOT EXISTS (SELECT 1 FROM {{db}}deliveries d WHERE d.message_key={{db}}messages.message_key)
                AND NOT EXISTS (SELECT 1 FROM {{db}}retained_messages r WHERE r.message_key={{db}}messages.message_key)"), bind_keys(batch)).await?;
        }
        self.exec("UPDATE {db}mqtt_state SET applied=?,applied_count=?,runtime_data=?,security_data=?,telemetry_data=?,iot_data=? WHERE singleton=1",
            vec![Int(pos), Int(applied_count), Data(Some(metadata.runtime)), Data(Some(metadata.security)),
                Data(Some(metadata.telemetry)), Data(Some(metadata.iot))]).await?;
        Ok(())
    }
    async fn load_rows(&mut self, pos: u64, mut meta: Row) -> ResultDb<State> {
        let mut state = State::default();
        let mut clients = HashMap::new();
        for mut row in self.query("SELECT client_key,client_id,epoch,owner_node,persistent,expires_at,delivery_count,attributes FROM {db}sessions", vec![]).await? {
            let key = row.key(0)?;
            let client_id: Arc<str> = row.text(1)?.into();
            if sha256(client_id.as_bytes()) != key { return Err(Error::BadRow); }
            clients.insert(key, (client_id.clone(), row.number(6)?, 0i64));
            state.load_session(SessionRow {
                client_id, epoch: row.number(2)? as u64, owner_node: row.number(3)? as u64,
                persistent: row.number(4)? != 0, expires_at: row.number(5)? as u64, attributes: row.data(7)?,
            })?;
        }
        for mut row in self.query("SELECT client_key,topic_filter,sub_order,qos,bridge,no_local,retain_as_published,identifier FROM {db}subscriptions", vec![]).await? {
            let (client, _, _) = clients.get(&row.key(0)?).ok_or(Error::BadRow)?;
            state.load_filter(client, FilterRow {
                filter: row.text(1)?.into(), order: row.number(2)? as u64, qos: qos(row.number(3)?)?,
                bridge: row.number(4)? != 0, no_local: row.number(5)? != 0, retain_as_published: row.number(6)? != 0,
                identifier: row.number(7)?.try_into().map_err(|_| Error::BadRow)?,
            })?;
        }
        let mut messages = HashMap::new();
        for mut row in self
            .query(
                "SELECT message_key,topic,qos,retain_flag,payload,attributes FROM {db}messages",
                vec![],
            )
            .await?
        {
            let key = row.key(0)?;
            let attributes = row.data(5)?;
            let (id, source, properties, expires, broker_expires): (u64, _, _, _, _) =
                rmp_serde::from_slice(&attributes)?;
            let message = Arc::new(Message {
                publication_id: id.into(),
                source,
                topic: row.text(1)?.into(),
                qos: qos(row.number(2)?)?,
                retain: row.number(3)? != 0,
                payload: row.data(4)?.into(),
                properties,
                expires,
                broker_expires,
            });
            let publication = Publication {
                message,
                attributes,
            };
            if publication.key() != key {
                return Err(Error::BadRow);
            }
            messages.insert(key, publication.message);
        }
        for mut row in self.query("SELECT client_key,seq_no,queue_kind,packet_id,qos,phase,duplicate_flag,message_key,attributes FROM {db}deliveries ORDER BY client_key,seq_no", vec![]).await? {
            let (client, _, next) = clients.get_mut(&row.key(0)?).ok_or(Error::BadRow)?;
            if row.number(1)? < 0 { return Err(Error::BadRow); }
            *next += 1;
            let message = row.bytes(7)?.map(|key| messages.get(key.as_slice()).cloned().ok_or(Error::BadRow)).transpose()?;
            let id = PacketId::new(row.number(3)?.try_into().map_err(|_| Error::BadRow)?);
            state.load_packet(client, Packet {
                kind: &row.text(2)?, id, qos: qos(row.number(4)?)?, phase: &row.text(5)?,
                duplicate: row.number(6)? != 0, message, attributes: row.data(8)?,
            })?;
        }
        if clients.values().any(|(_, expected, next)| expected != next) {
            return Err(Error::BadRow);
        }
        let mut retained = Vec::new();
        for mut row in self
            .query(
                "SELECT topic_key,topic,message_key,path_order FROM {db}retained_messages",
                vec![],
            )
            .await?
        {
            let message = messages.get(&row.key(2)?).ok_or(Error::BadRow)?;
            if row.key(0)? != sha256(message.topic.as_bytes())
                || row.text(1)? != message.topic.as_ref()
            {
                return Err(Error::BadRow);
            }
            let path: Vec<u64> = rmp_serde::from_slice(&row.data(3)?)?;
            retained.push((path, message));
        }
        retained.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for (path, message) in retained {
            state.load_retained(&path, message)?;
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

    pub(super) async fn load_checkpoint(&mut self) -> ResultDb<Option<(State, i64)>> {
        let meta = self.one("SELECT applied,runtime_data,security_data,telemetry_data,iot_data,applied_count FROM {db}mqtt_state WHERE singleton=1 FOR UPDATE", vec![]).await?;
        let position = meta.number(0)?;
        let count = meta.number(5)?;
        if !(0..=position).contains(&count) || (count == 0) != (position == 0) {
            return Err(Error::BadRow);
        }
        // Check both ends in one snapshot: a concurrent writer commits its
        // counter and rows together. This is not a replay barrier. Reject gaps
        // before committing a new lease or retiring an expired peer.
        let valid = self.one(
            "SELECT COUNT(*) FROM (
                SELECT COALESCE(MAX(pos),0) AS pos, COALESCE(SUM(written),0) AS written
                FROM (SELECT pos,written FROM {db}head UNION ALL SELECT pos,written FROM {db}journal_lanes) tails
             ) t CROSS JOIN (
                SELECT MAX(pos) AS pos, COUNT(*) AS entries FROM {db}journal WHERE pos>?
             ) j WHERE t.pos=COALESCE(j.pos,?) AND t.written=j.entries+?",
            vec![Int(position), Int(position), Int(count)],
        ).await?;
        if valid.number(0)? != 1 {
            return Err(Error::Gap(position));
        }
        if position == 0 {
            return Ok(None);
        }
        Ok(Some((self.load_rows(position as u64, meta).await?, count)))
    }
}

impl Worker {
    // At shutdown the last broker owns the final loss record. A new broker
    // could already have advanced the durable cursor while we were stopping.
    pub(super) async fn drain_rows(&mut self, end: super::Cut) -> ResultDb<()> {
        let through = self.client.lock_cursor().await?;
        if through <= self.applied {
            self.replay(end, None).await?;
        }
        self.client.project(&self.view, through).await
    }
}

impl Driver {
    async fn cursor(&mut self, lock: bool) -> ResultDb<i64> {
        let sql = if lock {
            "SELECT applied FROM {db}mqtt_state WHERE singleton=1 FOR UPDATE"
        } else {
            "SELECT applied FROM {db}mqtt_state WHERE singleton=1"
        };
        self.one(sql, vec![]).await?.number(0)
    }

    async fn lock_cursor(&mut self) -> ResultDb<i64> {
        self.begin().await?;
        self.cursor(true).await
    }

    async fn project(&mut self, view: &Arc<View>, through: i64) -> ResultDb<()> {
        let source = view.clone();
        let capture =
            tokio::task::spawn_blocking(move || Capture::read(&source, through)).await??;
        let mut position = through;
        if let Some(capture) = capture {
            position = capture.position;
            self.changes(capture, through).await?;
        }
        // A lagging broker still needs the original command's effects. Never
        // remove commands beyond this transaction's captured state.
        self.exec("DELETE FROM {db}journal WHERE pos<=? AND pos<=COALESCE((SELECT MIN(applied) FROM {db}nodes),?)",
            vec![Int(position),Int(position)]).await?;
        self.finish(true).await?;
        view.machine.write().unwrap().state.materialized(position);
        Ok(())
    }
}

pub(super) async fn run(
    (mut client, _guard): (Driver, super::driver::Wake),
    view: Arc<View>,
    id: i64,
) -> ResultDb<()> {
    let mut beat = tokio::time::interval_at(
        tokio::time::Instant::now() + super::HEARTBEAT,
        super::HEARTBEAT,
    );
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        beat.tick().await;
        // A slow writer coalesces ticks, never queues snapshots of the state.
        let coordinator = view.members.read().unwrap().coordinator;
        if coordinator == Some(id as u64) {
            let through = client.lock_cursor().await?;
            client.project(&view, through).await?;
        } else {
            let through = client.cursor(false).await?;
            view.machine.write().unwrap().state.materialized(through);
        }
    }
}
