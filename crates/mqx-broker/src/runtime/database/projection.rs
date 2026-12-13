//! A durable MQTT read model and the journal position it covers. Only the
//! coordinator writes rows. Its row lock fences concurrent handovers without
//! holding the journal writer lock while copying a busy client's queue.
use super::{
    Driver, Error, ResultDb, State, Worker,
    driver::{Param, Row},
};
use crate::{
    inbox::{Message, rows::Packet},
    state::rows::{FilterRow, Metadata, SessionRow},
};
use Param::{Data, Int, Key, Label, Text};
use mqx_codec::{PacketId, QoS};
use openssl::sha::{Sha256, sha256};
use std::{
    collections::{HashMap, HashSet},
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

// Replacing a client and its children is atomic. Publications are immutable:
// even a large fan-out writes the bytes only once, not once per delivery.
#[derive(Default)]
struct Changes {
    clients: Vec<Digest>,
    topics: Vec<Digest>,
    sessions: Vec<[Param; 8]>,
    subscriptions: Vec<[Param; 8]>,
    deliveries: Vec<[Param; 9]>,
    retained: Vec<[Param; 4]>,
    messages: HashMap<Digest, Publication>,
}

impl Changes {
    fn collect(state: &State, after: i64) -> ResultDb<Self> {
        let mut changes = Self::default();
        let mut seen = HashMap::new();
        let mut intern = |message: Arc<Message>| -> ResultDb<Digest> {
            let ptr = Arc::as_ptr(&message);
            if let Some(key) = seen.get(&ptr) {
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
            changes.messages.entry(key).or_insert(publication);
            seen.insert(ptr, key);
            Ok(key)
        };
        for (id, client) in state.changed_clients(after) {
            let key = sha256(id.as_bytes());
            changes.clients.push(key);
            let Some(client) = client? else {
                continue;
            };
            let s = client.session;
            changes.sessions.push([
                Key(Some(key)),
                Text(s.client_id.to_string()),
                Int(s.epoch as i64),
                Int(s.owner_node as i64),
                Int(i64::from(s.persistent)),
                Int(s.expires_at as i64),
                Int(client.packets.len() as i64),
                Data(Some(s.attributes)),
            ]);
            for filter in client.filters {
                changes.subscriptions.push([
                    Key(Some(key)),
                    Text(filter.filter.to_string()),
                    Int(filter.order as i64),
                    Int(filter.qos as i64),
                    Int(i64::from(filter.bridge)),
                    Int(i64::from(filter.no_local)),
                    Int(i64::from(filter.retain_as_published)),
                    Int(i64::from(filter.identifier)),
                ]);
            }
            for (seq, packet) in client.packets.into_iter().enumerate() {
                let message_key = packet.message.map(&mut intern).transpose()?;
                changes.deliveries.push([
                    Key(Some(key)),
                    Int(seq as i64),
                    Label(packet.kind),
                    Int(packet.id.map_or(0, |id| i64::from(id.get()))),
                    Int(packet.qos as i64),
                    Label(packet.phase),
                    Int(i64::from(packet.duplicate)),
                    Key(message_key),
                    Data(Some(packet.attributes)),
                ]);
            }
        }
        for (topic, value) in state.changed_retained(after) {
            let key = sha256(topic.as_bytes());
            changes.topics.push(key);
            if let Some((path, message)) = value {
                changes.retained.push([
                    Key(Some(key)),
                    Text(topic.into()),
                    Key(Some(intern(message)?)),
                    Data(Some(rmp_serde::to_vec(&path)?)),
                ]);
            }
        }
        Ok(changes)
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
    async fn insert_rows<const N: usize>(
        &mut self,
        table: &str,
        rows: Vec<[Param; N]>,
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
                &format!("INSERT INTO {{db}}{table} VALUES {values}"),
                rows.by_ref().take(count).flatten().collect(),
            )
            .await?;
        }
        Ok(())
    }

    async fn replace_rows(
        &mut self,
        mut rows: Changes,
        metadata: Metadata,
        pos: i64,
    ) -> ResultDb<()> {
        let mut obsolete = HashSet::new();
        // Capture just the old references being removed, not the entire store.
        // The foreign keys cascade a session deletion to its filters and inbox.
        for (keys, source, target, column) in [
            (&rows.clients, "deliveries", "sessions", "client_key"),
            (
                &rows.topics,
                "retained_messages",
                "retained_messages",
                "topic_key",
            ),
        ] {
            for keys in keys.chunks(BATCH) {
                let markers = markers(keys.len());
                let condition = format!("{column} IN ({markers})");
                let sql = format!(
                    "SELECT DISTINCT message_key FROM {{db}}{source} WHERE {condition} AND message_key IS NOT NULL"
                );
                for mut row in self.query(&sql, bind_keys(keys)).await? {
                    let key = row.key(0)?;
                    if !rows.messages.contains_key(&key) {
                        obsolete.insert(key);
                    }
                }
                self.exec(
                    &format!("DELETE FROM {{db}}{target} WHERE {condition}"),
                    bind_keys(keys),
                )
                .await?;
            }
        }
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
        self.insert_rows("sessions (client_key,client_id,epoch,owner_node,persistent,expires_at,delivery_count,attributes)", rows.sessions).await?;
        self.insert_rows("subscriptions (client_key,topic_filter,sub_order,qos,bridge,no_local,retain_as_published,identifier)", rows.subscriptions).await?;
        self.insert_rows("deliveries (client_key,seq_no,queue_kind,packet_id,qos,phase,duplicate_flag,message_key,attributes)", rows.deliveries).await?;
        self.insert_rows(
            "retained_messages (topic_key,topic,message_key,path_order)",
            rows.retained,
        )
        .await?;
        for batch in obsolete.into_iter().collect::<Vec<_>>().chunks(BATCH) {
            let markers = markers(batch.len());
            self.exec(&format!("DELETE FROM {{db}}messages WHERE message_key IN ({markers})
                AND NOT EXISTS (SELECT 1 FROM {{db}}deliveries d WHERE d.message_key={{db}}messages.message_key)
                AND NOT EXISTS (SELECT 1 FROM {{db}}retained_messages r WHERE r.message_key={{db}}messages.message_key)"), bind_keys(batch)).await?;
        }
        self.exec("UPDATE {db}mqtt_state SET applied=?,runtime_data=?,security_data=?,telemetry_data=?,iot_data=? WHERE singleton=1",
            vec![Int(pos), Data(Some(metadata.runtime)), Data(Some(metadata.security)),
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
            if row.number(1)? != *next { return Err(Error::BadRow); }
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
}

impl Worker {
    // Called under the head lock before admitting the new reader. The state
    // cursor protects all child tables from a concurrent projection commit.
    pub(super) async fn restore_rows(
        &mut self,
        head: i64,
        legacy_position: i64,
        legacy: Option<Vec<u8>>,
    ) -> ResultDb<()> {
        let meta = self.client.one("SELECT applied,runtime_data,security_data,telemetry_data,iot_data FROM {db}mqtt_state WHERE singleton=1 FOR UPDATE", vec![]).await?;
        let position = meta.number(0)?;
        if position < 0
            || position > head
            || legacy_position > head
            || (legacy_position != 0) != legacy.is_some()
        {
            return Err(Error::BadRow);
        }
        if position > 0 {
            if legacy.is_some() {
                return Err(Error::BadRow);
            }
            let state = self.client.load_rows(position as u64, meta).await?;
            self.view.machine.write().unwrap().install(state)?;
            self.applied = position;
        } else if let Some(bytes) = legacy {
            // V1 stored a complete broker image in head. Do not clear it until
            // its rows and the matching position are in the same transaction.
            let state = crate::snapshot::decode(&bytes)?;
            if legacy_position <= 0 || state.applied != legacy_position as u64 {
                return Err(Error::BadRow);
            }
            self.applied = legacy_position;
            {
                let mut machine = self.view.machine.write().unwrap();
                machine.install(state)?;
                machine.state.track_legacy_rows();
            }
            self.write_rows(0).await?;
            self.client
                .exec("UPDATE {db}head SET snapshot_pos=0,snapshot=NULL", vec![])
                .await?;
            self.forget_rows(legacy_position);
        }
        Ok(())
    }

    fn forget_rows(&self, through: i64) {
        self.view
            .machine
            .write()
            .unwrap()
            .state
            .materialized(through);
    }

    async fn write_rows(&mut self, after: i64) -> ResultDb<()> {
        let (changes, metadata) = {
            let machine = self.view.machine.read().unwrap();
            (
                Changes::collect(&machine.state, after)?,
                machine.state.metadata()?,
            )
        };
        self.client
            .replace_rows(changes, metadata, self.applied)
            .await
    }

    pub(super) async fn materialize(&mut self, last: Option<i64>) -> ResultDb<()> {
        self.client.begin().await?;
        let through = self
            .client
            .one(
                "SELECT applied FROM {db}mqtt_state WHERE singleton=1 FOR UPDATE",
                vec![],
            )
            .await?
            .number(0)?;
        if through <= self.applied {
            // On final shutdown include the committed lease loss, disconnects
            // and wills, not just the last publish before the broker stopped.
            if let Some(end) = last {
                self.replay(end).await?;
            }
            if through < self.applied {
                self.write_rows(through).await?;
            }
            // A lagging live node still needs the actual delivery effects.
            self.client.exec("DELETE FROM {db}journal WHERE pos<=? AND pos<=COALESCE((SELECT MIN(applied) FROM {db}nodes),?)",
                vec![Int(self.applied), Int(self.applied)]).await?;
        }
        self.client.finish(true).await?;
        self.forget_rows(self.applied);
        Ok(())
    }

    pub(super) async fn follow_materialization(&mut self) -> ResultDb<()> {
        let through = self
            .client
            .one(
                "SELECT applied FROM {db}mqtt_state WHERE singleton=1",
                vec![],
            )
            .await?
            .number(0)?;
        self.forget_rows(through);
        Ok(())
    }
}
