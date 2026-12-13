//! A durable MQTT read model and the journal position it covers. Only the
//! coordinator writes rows. Its row lock fences concurrent handovers without
//! holding the journal writer lock while copying a busy client's queue.
use super::{
    Driver, Error, ResultDb, State, View, Worker,
    driver::{Param, Row},
};
use crate::{
    inbox::Message,
    state::rows::{Client, FilterRow, MetadataDelta, Revisions},
};
use Param::{Data, Int, Key, Label, Text};
use openssl::sha::sha256;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

type Digest = [u8; 32];
const BATCH: usize = 128;

struct Publication {
    message: Arc<Message>,
    attributes: Option<Vec<u8>>,
}

impl Publication {
    fn prepare(message: Arc<Message>) -> ResultDb<(Digest, Self)> {
        if message.publication_id.value.get().is_none() {
            return Err(Error::BadRow);
        }
        let (key, attributes) = message.projection_key()?;
        Ok((
            key,
            Self {
                message,
                attributes,
            },
        ))
    }
}

// A client header is independent of its subscriptions and its inbox. Never
// delete a live session merely to update it: both child tables cascade.
const SESSIONS: &str =
    "client_key,epoch,owner_node,persistent,expires_at,delivery_count,attributes,client_id";
const FILTERS: &str = "client_key,sub_order,topic_filter,qos,bridge,no_local,retain_as_published,identifier,rotation_order";
const PACKETS: &str =
    "client_key,seq_no,queue_kind,packet_id,qos,phase,duplicate_flag,message_key,attributes";
const RETAINED: &str = "topic_key,message_key,path_order,topic";

type Topic = Option<(Vec<u64>, Arc<Message>)>;
#[derive(Clone, Copy)]
pub(super) struct SavedMetadata {
    position: i64,
    revisions: Revisions,
    hashes: [Digest; 4],
}

#[derive(Default)]
struct Filters {
    resets: Vec<Digest>,
    removed: Vec<(Digest, i64)>,
    updates: Vec<(Digest, FilterRow)>,
}

struct Capture {
    position: i64,
    applied_count: i64,
    metadata: MetadataDelta,
    revisions: Revisions,
    clients: Vec<(Digest, Client)>,
    removed_sessions: Vec<Digest>,
    filters: Filters,
    topics: Vec<(Digest, Topic)>,
}
impl Capture {
    fn read(view: &View, through: i64, prior: Option<Revisions>) -> ResultDb<Option<Self>> {
        let machine = view.machine.read().unwrap();
        let state = &machine.state;
        let position = state.applied as i64;
        if position <= through {
            return Ok(None);
        }
        let mut clients = Vec::new();
        let mut removed_sessions = Vec::new();
        for (id, client) in state.changed_clients(through) {
            let key = sha256(id.as_bytes());
            match client? {
                Some(client) => clients.push((key, client)),
                None if through != 0 => removed_sessions.push(key),
                None => (),
            }
        }
        let mut filters = Filters::default();
        for (id, reset, edits) in state.changed_filters(through) {
            let key = sha256(id.as_bytes());
            if reset {
                filters.resets.push(key);
            }
            for (order, row) in edits {
                match row {
                    Some(row) => filters.updates.push((key, row.clone())),
                    None => filters.removed.push((key, order as i64)),
                }
            }
        }
        let topics = state
            .changed_retained(through)
            .map(|(topic, value)| (sha256(topic.as_bytes()), value))
            .collect();
        let (revisions, metadata) = state.metadata(prior)?;
        Ok(Some(Self {
            position,
            applied_count: view
                .applied_count
                .load(std::sync::atomic::Ordering::Relaxed),
            metadata,
            revisions,
            clients,
            removed_sessions,
            filters,
            topics,
        }))
    }
}

#[derive(Default)]
struct Prior {
    header: Option<Row>,
    prefix_end: Option<i64>,
    packets: BTreeMap<i64, (Option<Digest>, Row)>,
}

impl Prior {
    fn packet(&mut self, mut row: Row) -> ResultDb<()> {
        let msg = row
            .bytes(7)?
            .map(|v| v.try_into().map_err(|_| Error::BadRow))
            .transpose()?;
        self.packets.insert(row.number(1)?, (msg, row));
        Ok(())
    }
}

#[derive(Default)]
struct Changes {
    sessions: Vec<[Param; 8]>,
    deliveries: Vec<[Param; 9]>,
    retained: Vec<[Param; 4]>,
    removed_packets: Vec<(Digest, i64)>,
    removed_topics: Vec<Digest>,
    messages: HashMap<Digest, Publication>,
    obsolete: HashSet<Digest>,
}

impl Changes {
    fn reference(&mut self, key: Digest, publication: Publication) {
        if publication.message.publication_id.cold().is_none() {
            self.messages.entry(key).or_insert(publication);
        }
    }

    fn client(&mut self, key: Digest, client: Client, mut old: Prior) -> ResultDb<()> {
        let s = client.session;
        let count = (client.prefix + client.packets.len()) as i64;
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

        // Use sparse, ordered slots, not Vec indices. A PUBACK removing the
        // front packet must not renumber every other queued delivery. Reuse
        // slots left to right, including repeated copies of a publication.
        // The materialized, disconnected prefix is immutable. Only compare
        // the in-memory tail against appends from previous projection passes.
        let mut next = match old.prefix_end {
            Some(seq) if seq >= 0 => seq.checked_add(1).ok_or(Error::BadRow)?,
            None if client.prefix == 0 => 0,
            _ => return Err(Error::BadRow),
        };
        let slots = old
            .packets
            .iter()
            .map(|(&n, (msg, _))| (*msg, n))
            .collect::<BTreeSet<_>>();
        let last = old.packets.last_key_value().map_or(-1, |(&n, _)| n);
        for packet in client.packets {
            let publication = packet.message.map(Publication::prepare).transpose()?;
            let message = publication.as_ref().map(|(key, _)| *key);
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
            match old.packets.remove(&seq) {
                // The existing FK proves the publication is present, even
                // if the QoS handshake or duplicate flag changed.
                Some((old_key, mut previous)) if old_key == message => {
                    if previous.matches(2, &row[2..7])? && previous.matches(8, &row[8..])? {
                        continue;
                    }
                }
                old => {
                    if let Some((old_key, _)) = old {
                        self.obsolete.extend(old_key);
                    }
                    if let Some((key, publication)) = publication {
                        self.reference(key, publication);
                    }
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

fn bind_keys(keys: &[Digest]) -> Vec<Param> {
    keys.iter().map(|k| Key(Some(*k))).collect()
}

// Group clients by resident work, not just client count. A single large
// client is still compared as a unit to preserve slot order.
fn client_batch<T>(clients: &[(Digest, T)], count: impl Fn(&T) -> usize) -> usize {
    let mut rows = 0;
    for (i, (_, client)) in clients.iter().take(BATCH).enumerate() {
        rows += count(client);
        if i != 0 && rows > 1024 {
            return i;
        }
    }
    clients.len().min(BATCH)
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
            // MariaDB 11.8 scans the whole table for a singleton row IN
            // list, including a one-row remainder after a full batch.
            if let [(key, n)] = batch {
                self.exec(
                    &format!("DELETE FROM {{db}}{table} WHERE client_key=? AND {column}=?"),
                    vec![Key(Some(*key)), Int(*n)],
                )
                .await?;
                continue;
            }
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
    async fn prior_clients(
        &mut self,
        batch: &[(Digest, Client)],
        emptied: &mut Vec<Digest>,
    ) -> ResultDb<HashMap<Digest, Prior>> {
        let mut clients = HashMap::<Digest, Prior>::with_capacity(batch.len());
        let sql = format!(
            "SELECT {SESSIONS} FROM {{db}}sessions WHERE client_key IN ({})",
            markers(batch.len())
        );
        let keys = batch.iter().map(|(key, _)| Key(Some(*key))).collect();
        for mut row in self.query(&sql, keys).await? {
            let key = row.key(0)?;
            clients.entry(key).or_default().header = Some(row);
        }

        let mut packets = Vec::new();
        let mut parked = Vec::new();
        for (key, client) in batch {
            let Some(old) = clients.get_mut(key) else {
                continue;
            };
            let count = usize::try_from(old.header.as_ref().unwrap().number(5)?)
                .map_err(|_| Error::BadRow)?;
            if client.prefix == 0 {
                if count != 0 && client.packets.is_empty() {
                    emptied.push(*key);
                } else if count != 0 {
                    packets.push(*key);
                }
            } else if client.prefix == count {
                parked.push(*key);
            } else {
                // Another checkpoint may already contain part of this tail.
                // Seek backwards from the end, including one boundary slot.
                let n = count.checked_sub(client.prefix).ok_or(Error::BadRow)? + 1;
                let sql = format!(
                    "SELECT {PACKETS} FROM {{db}}deliveries WHERE client_key=? ORDER BY seq_no DESC {}",
                    self.limit(n)
                );
                let mut rows = self.query(&sql, vec![Key(Some(*key))]).await?;
                if rows.len() != n {
                    return Err(Error::BadRow);
                }
                old.prefix_end = Some(rows.pop().unwrap().number(1)?);
                for row in rows {
                    old.packet(row)?;
                }
            }
        }
        if !parked.is_empty() {
            let keys = markers(parked.len());
            let sql = match self {
                // InnoDB can skip between groups on (client_key, seq_no).
                // MySQL may sort every match for a correlated DESC LIMIT 1.
                Self::Mysql(_) => format!(
                    "SELECT client_key,MAX(seq_no) FROM {{db}}deliveries
                     WHERE client_key IN ({keys}) GROUP BY client_key"
                ),
                Self::Postgres(_) => format!(
                    "SELECT s.client_key,COALESCE((SELECT d.seq_no FROM {{db}}deliveries d
                     WHERE d.client_key=s.client_key ORDER BY d.seq_no DESC LIMIT 1),-1)
                     FROM {{db}}sessions s WHERE s.client_key IN ({keys})"
                ),
                Self::Oracle(_) => format!(
                    "SELECT s.client_key,COALESCE((SELECT MAX(d.seq_no) FROM {{db}}deliveries d
                     WHERE d.client_key=s.client_key),-1)
                     FROM {{db}}sessions s WHERE s.client_key IN ({keys})"
                ),
            };
            for mut row in self.query(&sql, bind_keys(&parked)).await? {
                clients
                    .get_mut(&row.key(0)?)
                    .ok_or(Error::BadRow)?
                    .prefix_end = Some(row.number(1)?);
            }
        }
        if !packets.is_empty() {
            let sql = format!(
                "SELECT {PACKETS} FROM {{db}}deliveries WHERE client_key IN ({})",
                markers(packets.len())
            );
            for mut row in self.query(&sql, bind_keys(&packets)).await? {
                clients
                    .get_mut(&row.key(0)?)
                    .ok_or(Error::BadRow)?
                    .packet(row)?;
            }
        }
        Ok(clients)
    }

    async fn write_filters(&mut self, filters: Filters) -> ResultDb<()> {
        self.remove_rows("subscriptions", "client_key", &filters.resets)
            .await?;
        self.remove_children("subscriptions", "sub_order", &filters.removed)
            .await?;
        let mut updates = filters.updates.into_iter();
        while updates.len() != 0 {
            let batch = updates
                .by_ref()
                .take(BATCH)
                .map(|(key, f)| {
                    [
                        Key(Some(key)),
                        Int(f.order as i64),
                        Text(f.filter.to_string()),
                        Int(f.qos as i64),
                        Int(i64::from(f.bridge)),
                        Int(i64::from(f.no_local)),
                        Int(i64::from(f.retain_as_published)),
                        Int(i64::from(f.identifier)),
                        Int(f.rotation as i64),
                    ]
                })
                .collect();
            self.merge_rows("subscriptions", FILTERS, 2, batch).await?;
        }
        Ok(())
    }

    async fn remove_orphans(
        &mut self,
        mut keys: impl ExactSizeIterator<Item = Digest>,
    ) -> ResultDb<()> {
        while keys.len() != 0 {
            let markers = markers(keys.len().min(BATCH));
            self.exec(&format!("DELETE FROM {{db}}messages WHERE message_key IN ({markers})
                AND NOT EXISTS (SELECT 1 FROM {{db}}deliveries d WHERE d.message_key={{db}}messages.message_key)
                AND NOT EXISTS (SELECT 1 FROM {{db}}retained_messages r WHERE r.message_key={{db}}messages.message_key)"),
                keys.by_ref().take(BATCH).map(|k| Key(Some(k))).collect()).await?;
        }
        Ok(())
    }

    // Only after all new references have been installed can an old publication
    // be reclaimed. Seek past deleted rows even before the transaction commits.
    async fn clear_queues(&mut self, clients: &[Digest], table: &str) -> ResultDb<()> {
        for batch in clients.chunks(BATCH) {
            let mut after = None;
            loop {
                let mut args = bind_keys(batch);
                let lower = if let Some((key, seq)) = after {
                    self.after_child("seq_no", key, seq, &mut args)
                } else {
                    String::new()
                };
                let sql = format!(
                    "SELECT client_key,seq_no,message_key FROM {{db}}deliveries WHERE client_key IN ({}) {lower}
                     ORDER BY client_key,seq_no {}",
                    markers(batch.len()), self.limit(BATCH + 1)
                );
                let rows = self.query(&sql, args).await?;
                let more = rows.len() > BATCH;
                let mut packets = Vec::new();
                let mut obsolete = Vec::with_capacity(rows.len().min(BATCH));
                for mut row in rows.into_iter().take(BATCH) {
                    if more {
                        packets.push((row.key(0)?, row.number(1)?));
                    }
                    if let Some(key) = row.bytes(2)? {
                        obsolete.push(key.try_into().map_err(|_| Error::BadRow)?);
                    }
                }
                if more {
                    after = packets.last().copied();
                    self.remove_children("deliveries", "seq_no", &packets)
                        .await?;
                } else {
                    // For removed sessions the FK cascade also clears filters.
                    self.remove_rows(table, "client_key", batch).await?;
                }
                self.remove_orphans(obsolete.into_iter()).await?;
                if !more {
                    break;
                }
            }
        }
        Ok(())
    }

    async fn insert_publications(
        &mut self,
        messages: HashMap<Digest, Publication>,
    ) -> ResultDb<()> {
        const TABLE: &str = "messages (message_key,topic,qos,retain_flag,payload,attributes)";
        let mut messages = messages.into_iter();
        let mut batch = Vec::with_capacity(messages.len().min(BATCH));
        let mut existing = HashSet::new();
        while messages.len() != 0 {
            batch.extend(messages.by_ref().take(BATCH));
            let sql = format!(
                "SELECT message_key FROM {{db}}messages WHERE message_key IN ({})",
                markers(batch.len())
            );
            let keys = batch.iter().map(|(key, _)| Key(Some(*key))).collect();
            existing.clear();
            for mut row in self.query(&sql, keys).await? {
                existing.insert(row.key(0)?);
            }
            let mut publications = Vec::new();
            let mut size = 0;
            for (key, publication) in batch.drain(..) {
                if existing.contains(&key) {
                    continue;
                }
                let msg = publication.message;
                let attributes = match publication.attributes {
                    Some(attributes) => attributes,
                    None => msg.sql_attributes()?,
                };
                let bytes = msg.payload.len() + msg.topic.len() + attributes.len();
                if !publications.is_empty() && size + bytes > 1024 * 1024 {
                    self.insert_rows(TABLE, std::mem::take(&mut publications))
                        .await?;
                    size = 0;
                }
                size += bytes;
                publications.push([
                    Key(Some(key)),
                    Text(msg.topic.to_string()),
                    Int(msg.qos as i64),
                    Int(i64::from(msg.retain)),
                    Param::Payload(super::driver::Payload(msg.payload.clone())),
                    Data(Some(attributes)),
                ]);
            }
            self.insert_rows(TABLE, publications).await?;
        }
        Ok(())
    }

    async fn changes(
        &mut self,
        capture: Capture,
        through: i64,
        prior: Option<[Digest; 4]>,
    ) -> ResultDb<SavedMetadata> {
        let Capture {
            position: pos,
            applied_count,
            metadata,
            revisions,
            clients,
            removed_sessions,
            filters,
            topics,
        } = capture;
        let mut rows = Changes::default();
        let mut emptied = Vec::new();
        let mut clients = clients.into_iter();
        while clients.len() != 0 {
            let n = client_batch(clients.as_slice(), |c| c.packets.len());
            let mut prior = if through == 0 {
                HashMap::new()
            } else {
                self.prior_clients(&clients.as_slice()[..n], &mut emptied)
                    .await?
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
                    let (message, publication) = Publication::prepare(msg)?;
                    match old {
                        Some((prev, order)) if prev == message => {
                            if path == order {
                                continue;
                            }
                        }
                        old => {
                            if let Some((prev, _)) = old {
                                rows.obsolete.insert(prev);
                            }
                            rows.reference(message, publication);
                        }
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
        let mut obsolete = rows.obsolete;
        obsolete.retain(|k| !rows.messages.contains_key(k));
        self.remove_rows("retained_messages", "topic_key", &rows.removed_topics)
            .await?;
        self.remove_children("deliveries", "seq_no", &rows.removed_packets)
            .await?;
        // Existing data can be shared with unchanged sessions and retained topics.
        self.insert_publications(rows.messages).await?;
        self.merge_rows("sessions", SESSIONS, 1, rows.sessions)
            .await?;
        self.write_filters(filters).await?;
        self.merge_rows("deliveries", PACKETS, 2, rows.deliveries)
            .await?;
        self.merge_rows("retained_messages", RETAINED, 1, rows.retained)
            .await?;
        self.clear_queues(&emptied, "deliveries").await?;
        self.clear_queues(&removed_sessions, "sessions").await?;
        self.remove_orphans(obsolete.into_iter()).await?;
        let mut update = String::from("UPDATE {db}mqtt_state SET applied=?,applied_count=?");
        let mut params = vec![Int(pos), Int(applied_count)];
        let mut hashes = prior.unwrap_or_default();
        for (i, (column, data)) in [
            ("runtime_data", Some(metadata.runtime)),
            ("security_data", metadata.security),
            ("telemetry_data", Some(metadata.telemetry)),
            ("iot_data", metadata.iot),
        ]
        .into_iter()
        .enumerate()
        {
            let Some(data) = data else { continue };
            hashes[i] = sha256(&data);
            if prior.as_ref().is_none_or(|old| old[i] != hashes[i]) {
                update.push(',');
                update.push_str(column);
                update.push_str("=?");
                params.push(Data(Some(data)));
            }
        }
        update.push_str(" WHERE singleton=1");
        self.exec(&update, params).await?;
        Ok(SavedMetadata {
            position: pos,
            revisions,
            hashes,
        })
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
        self.recovery_timeout().await?;
        self.cursor(true).await
    }

    async fn project(&mut self, view: &Arc<View>, through: i64) -> ResultDb<()> {
        use std::sync::atomic::Ordering;
        // Revisions are local. Re-encode every section after startup or a
        // handoff, and never publish a new revision until the commit succeeds.
        let prior = view
            .metadata
            .lock()
            .unwrap()
            .filter(|m| m.position == through);
        let revisions = prior.map(|m| m.revisions);
        let source = view.clone();
        let capture =
            tokio::task::spawn_blocking(move || Capture::read(&source, through, revisions))
                .await??;
        let mut position = through;
        let mut saved = None;
        if let Some(capture) = capture {
            position = capture.position;
            // A peer can still be reading the old offline queue or retained
            // value to apply this command. Its applied cursor is the read pin.
            // Never wait for a peer while holding the checkpoint lock.
            let owner = view.machine.read().unwrap().owner;
            let deadline = tokio::time::Instant::now() + super::HEARTBEAT * 2;
            while self
                .one(
                    "SELECT COUNT(*) FROM {db}nodes WHERE applied<? AND (id<>? OR token<>?)",
                    vec![
                        Int(position),
                        Int(owner.node as i64),
                        Param::Token(owner.incarnation),
                    ],
                )
                .await?
                .number(0)?
                != 0
            {
                self.finish(false).await?;
                if tokio::time::Instant::now() >= deadline {
                    tracing::warn!(position, "MQTT checkpoint waiting for a slow broker");
                    return Ok(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                if self.lock_cursor().await? != through {
                    self.finish(false).await?;
                    return Ok(());
                }
            }
            saved = Some(
                self.changes(capture, through, prior.map(|m| m.hashes))
                    .await?,
            );
        }
        // Bound each delete statement. Never use elapsed time or a position
        // difference as a count: journal positions are sparse.
        let safe = self
            .one(
                "SELECT COALESCE(MIN(applied),?) FROM {db}nodes",
                vec![Int(position)],
            )
            .await?
            .number(0)?
            .min(position);
        let delete = match self {
            Self::Postgres(_) => {
                // A semi-join against 4096 keys can scan the whole journal.
                // The sealed prefix has no future inserts, so use its bounds.
                "DELETE FROM {db}journal WHERE pos BETWEEN (SELECT MIN(pos) FROM {db}journal)
                 AND (SELECT MAX(pos) FROM (SELECT pos FROM {db}journal WHERE pos<=? ORDER BY pos LIMIT 4096) AS batch)"
            }
            Self::Mysql(_) => "DELETE FROM {db}journal WHERE pos<=? ORDER BY pos LIMIT 4096",
            Self::Oracle(_) => {
                "DELETE FROM {db}journal WHERE pos BETWEEN (SELECT MIN(pos) FROM {db}journal)
                 AND (SELECT MAX(pos) FROM (SELECT pos FROM {db}journal WHERE pos<=? ORDER BY pos) WHERE ROWNUM<=4096)"
            }
        };
        let mut removed = self.exec(delete, vec![Int(safe)]).await?;
        self.finish(true).await?;
        if let Some(saved) = saved {
            *view.metadata.lock().unwrap() = Some(saved);
        }
        view.projected.store(position, Ordering::Release);
        view.pruned.fetch_add(removed, Ordering::Relaxed);
        // The safe prefix cannot grow new readers. Drain it in separate
        // transactions without monopolizing the cursor lock during a join.
        while removed == 4096 {
            removed = self.exec(delete, vec![Int(safe)]).await?;
            self.flush_oracle().await?;
            view.pruned.fetch_add(removed, Ordering::Relaxed);
        }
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
            view.projected
                .store(through, std::sync::atomic::Ordering::Release);
        }
    }
}
