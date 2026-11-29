//! Standalone snapshots and read-only migration from Mosquitto.

mod encrypted;
mod mosquitto;

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    hash::{BuildHasherDefault, DefaultHasher},
    io::{self, BufReader, BufWriter, Read, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use bytes::{Buf, Bytes};
use mqx_atrest::DataKey;
use mqx_codec::{PacketId, QoS};
use serde::{Deserialize, Serialize, ser::SerializeStruct};

use crate::{
    inbox::{Message, Publisher},
    state::BridgeState,
};

const HEADER: &[u8] = b"MQXPERSIST\0\x01";

/// MQTT data that survives a broker process restart, without process or Raft ownership.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct PersistentState {
    pub(crate) messages: Vec<Arc<Message>>,
    pub(crate) retained: Vec<usize>,
    pub(crate) sessions: Vec<PersistentSession>,
    // Import provenance is local; the Raft import command identifies it on replay.
    #[serde(skip)]
    pub(crate) from_mosquitto: bool,
    // Sparse entries keyed by position in `retained`, in position order.
    // These appended fields are optional in the on-disk array.
    #[serde(default)]
    pub(crate) retained_store_times: Vec<(usize, Duration)>,
    #[serde(default)]
    pub(crate) iot: Option<Box<mqx_iot::Store>>,
    #[serde(default)]
    pub(crate) last_iot_epoch: u64,
}

impl Serialize for PersistentState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let epoch = self.last_iot_epoch != 0;
        let iot = epoch || self.iot.is_some();
        let retained_times = iot || !self.retained_store_times.is_empty();
        let mut image = serializer.serialize_struct(
            "PersistentState",
            3 + usize::from(retained_times) + usize::from(iot) + usize::from(epoch),
        )?;
        image.serialize_field("messages", &self.messages)?;
        image.serialize_field("retained", &self.retained)?;
        image.serialize_field("sessions", &self.sessions)?;
        if retained_times {
            image.serialize_field("retained_store_times", &self.retained_store_times)?;
        }
        if iot {
            image.serialize_field("iot", &self.iot)?;
        }
        if epoch {
            image.serialize_field("last_iot_epoch", &self.last_iot_epoch)?;
        }
        image.end()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistentSession {
    pub(crate) publisher: Publisher,
    pub(crate) last_mid: u16,
    pub(crate) expiry_interval: Option<u32>,
    pub(crate) expires: Option<Duration>,
    pub(crate) bridge: Option<BridgeState>,
    pub(crate) subscriptions: Vec<PersistentSubscription>,
    pub(crate) outgoing: Vec<PersistentOutgoing>,
    // An inbound QoS 2 packet ID can outlive its payload.
    pub(crate) incoming: Vec<(PacketId, Option<usize>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistentSubscription {
    pub(crate) filter: Arc<str>,
    pub(crate) order: u64,
    pub(crate) qos: QoS,
    pub(crate) no_local: bool,
    pub(crate) retain_as_published: bool,
    pub(crate) identifier: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistentOutgoing {
    // Only a QoS 2 release may keep its packet ID without a message.
    pub(crate) message: Option<usize>,
    pub(crate) id: Option<PacketId>,
    pub(crate) qos: QoS,
    pub(crate) retain: bool,
    pub(crate) dup: bool,
    pub(crate) release: bool,
    pub(crate) queued: bool,
    pub(crate) identifier: u32,
}

/// Counts in a restored persistence image, before applying current expiry policy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceCounts {
    pub messages: usize,
    pub retained: usize,
    pub sessions: usize,
    pub subscriptions: usize,
    pub client_messages: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct PendingImport {
    pub(crate) length: usize,
    pub(crate) parts: Vec<Bytes>,
    #[serde(default)]
    pub(crate) received_at: Duration,
}

impl PendingImport {
    const IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

    pub(crate) fn deadline(&self) -> Duration {
        self.received_at.saturating_add(Self::IDLE_TIMEOUT)
    }

    pub(crate) fn expired(&self, now: Duration) -> bool {
        self.deadline() <= now || self.received_at > now.saturating_add(Self::IDLE_TIMEOUT)
    }

    pub(crate) fn decode(self) -> io::Result<PersistentState> {
        let mut reader = ImportReader {
            parts: self.parts.into_iter(),
            current: Bytes::new(),
        };
        let image: PersistentState = rmp_serde::from_read(&mut reader).map_err(invalid)?;
        if reader.read(&mut [0])? != 0 {
            return Err(invalid("trailing data in replicated persistence import"));
        }
        image.validate()?;
        Ok(image)
    }
}

struct ImportReader {
    parts: std::vec::IntoIter<Bytes>,
    current: Bytes,
}

impl Read for ImportReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() {
            let Some(next) = self.parts.next() else {
                return Ok(0);
            };
            self.current = next;
        }
        let count = self.current.len().min(output.len());
        self.current.copy_to_slice(&mut output[..count]);
        Ok(count)
    }
}

impl PersistentState {
    pub fn counts(&self) -> PersistenceCounts {
        PersistenceCounts {
            messages: self.messages.len(),
            retained: self.retained.len(),
            sessions: self.sessions.len(),
            subscriptions: self.sessions.iter().map(|s| s.subscriptions.len()).sum(),
            client_messages: self
                .sessions
                .iter()
                .map(|s| s.incoming.len() + s.outgoing.len())
                .sum(),
        }
    }

    /// Older snapshots lack a broker deadline and must be replaced before serving.
    pub fn needs_message_age_upgrade(&self) -> bool {
        self.messages
            .iter()
            .any(|message| message.broker_expires.is_none())
    }

    pub(crate) fn cap_message_ages(&mut self, now: Duration) {
        let mut stored_by_message = HashMap::<usize, Duration>::new();
        for &(position, at) in &self.retained_store_times {
            let index = self.retained[position];
            if self.messages[index].broker_expires.is_none() {
                stored_by_message
                    .entry(index)
                    .and_modify(|oldest| *oldest = (*oldest).min(at))
                    .or_insert(at);
            }
        }
        // Mosquitto does not record a publication time. Old native snapshots
        // may have a retained store time; otherwise use the first restore.
        // Do this before sharing the Arcs with the retained tree or inboxes.
        for (index, message) in self.messages.iter_mut().enumerate() {
            if message.broker_expires.is_none() {
                let published_at = stored_by_message.get(&index).copied().unwrap_or(now);
                Arc::make_mut(message).cap_age(published_at);
            }
        }
    }

    pub fn read_snapshot(path: &Path) -> io::Result<Option<Self>> {
        let Some(file) = open_database(path)? else {
            return Ok(None);
        };
        let mut reader = BufReader::new(file);
        let mut header = [0; HEADER.len()];
        match reader.read_exact(&mut header) {
            Ok(()) if header == HEADER => {}
            Ok(()) => return Err(unrecognised_header()),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(unrecognised_header());
            }
            Err(error) => return Err(error),
        }
        Self::decode_snapshot(reader).map(Some)
    }

    pub fn read_encrypted_snapshot(path: &Path, key: &DataKey) -> io::Result<Option<Self>> {
        let Some(file) = open_database(path)? else {
            return Ok(None);
        };
        let reader = encrypted::Reader::new(BufReader::new(file), key)?;
        // MessagePack can wrap a reader error in a decode error. No failure
        // after opening an encrypted stream makes it eligible for discard.
        Self::decode_snapshot(reader)
            .map(Some)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))
    }

    fn decode_snapshot(mut reader: impl Read) -> io::Result<Self> {
        let state: Self = rmp_serde::from_read(&mut reader).map_err(invalid)?;
        if reader.read(&mut [0])? != 0 {
            return Err(invalid("trailing data in MQExtended persistence file"));
        }
        state.validate()?;
        Ok(state)
    }

    /// Does not change the source DB. Listener ports resolve to stable security IDs.
    pub fn read_mosquitto(
        path: &Path,
        security_id: impl Fn(u16) -> u64,
    ) -> io::Result<Option<Self>> {
        let Some(file) = open_database(path)? else {
            return Ok(None);
        };
        let mut state = mosquitto::read(BufReader::new(file), security_id)?;
        state.from_mosquitto = true;
        Ok(Some(state))
    }

    /// libcommon/file_common.c: mosquitto_write_file preserves the previous
    /// database until the replacement has been written and synced.
    pub fn write_snapshot(&self, path: &Path) -> io::Result<()> {
        self.write_snapshot_with_key(path, None, false)
    }

    pub fn write_encrypted_snapshot(&self, path: &Path, key: &DataKey) -> io::Result<()> {
        self.write_snapshot_with_key(path, Some(key), false)
    }

    /// Reserved for the uncommitted, empty first image; never used for autosave.
    pub fn encrypted_bootstrap_path(path: &Path) -> std::path::PathBuf {
        path.with_added_extension("kms-init")
    }

    /// Establish the key and storage mode before admitting traffic. Never
    /// replace a snapshot another process installed during initialization.
    pub fn initialize_encrypted_snapshot(path: &Path, key: &DataKey) -> io::Result<()> {
        Self::default().write_snapshot_with_key(path, Some(key), true)
    }

    fn write_snapshot_with_key(
        &self,
        path: &Path,
        key: Option<&DataKey>,
        initialize: bool,
    ) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // libcommon/file_common.c: mosquitto_write_file unlinks a fixed
        // staging name before opening it, since it may alias the live image.
        // Exclusive creation prevents following a newly appeared symlink.
        #[cfg(unix)]
        let directory = File::open(parent)?;
        let staging = if initialize {
            // Serialize initializers, including recovery of an interrupted
            // first write. An old .kms-init cannot contain committed MQTT data.
            #[cfg(unix)]
            directory.try_lock()?;
            if path.try_exists()? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Self::encrypted_bootstrap_path(path)
        } else {
            path.with_added_extension("new")
        };
        match std::fs::remove_file(&staging) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut temporary = tempfile::Builder::new()
            .prefix(staging.file_name().ok_or(io::ErrorKind::InvalidInput)?)
            .rand_bytes(0)
            .tempfile_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // libcommon/file_common.c: mosquitto_fopen opens the DB with
            // umask 0077, independent of the process's ordinary umask.
            temporary
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let mut writer = BufWriter::new(temporary.as_file_mut());
        if let Some(key) = key {
            let mut encrypted = encrypted::Writer::new(&mut writer, key)?;
            self.serialize(&mut rmp_serde::Serializer::new(&mut encrypted))
                .map_err(io::Error::other)?;
            encrypted.finish()?;
        } else {
            writer.write_all(HEADER)?;
            self.serialize(&mut rmp_serde::Serializer::new(&mut writer))
                .map_err(io::Error::other)?;
        }
        writer.flush()?;
        drop(writer);
        temporary.as_file().sync_all()?;
        if initialize {
            temporary.persist_noclobber(path)?;
        } else {
            temporary.persist(path)?;
        }
        #[cfg(unix)]
        directory.sync_all()?;
        Ok(())
    }

    fn validate(&self) -> io::Result<()> {
        let exists = |index: usize| index < self.messages.len();
        if !self.retained.iter().copied().all(exists)
            || self.sessions.iter().any(|session| {
                session
                    .incoming
                    .iter()
                    .any(|&(_, message)| message.is_some_and(|index| !exists(index)))
                    || session.outgoing.iter().any(|entry| {
                        entry.message.is_some_and(|index| !exists(index))
                            || (entry.message.is_none() && !entry.release)
                            || (entry.qos != QoS::AtMostOnce && entry.id.is_none())
                            || (entry.release
                                && (entry.qos != QoS::ExactlyOnce || entry.id.is_none()))
                    })
            })
        {
            return Err(invalid("invalid persisted message reference"));
        }
        let mut clients = HashSet::<_, BuildHasherDefault<DefaultHasher>>::with_capacity_and_hasher(
            self.sessions.len(),
            BuildHasherDefault::default(),
        );
        if self
            .sessions
            .iter()
            .any(|session| !clients.insert(session.publisher.id.as_ref()))
        {
            return Err(invalid("duplicate persisted client ID"));
        }
        if self
            .retained_store_times
            .last()
            .is_some_and(|&(position, _)| position >= self.retained.len())
            || self
                .retained_store_times
                .windows(2)
                .any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(invalid("invalid persisted retained store time position"));
        }
        Ok(())
    }
}

fn open_database(path: &Path) -> io::Result<Option<File>> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = nix::libc::O_NONBLOCK;
        if std::env::var_os("MOSQUITTO_UNSAFE_ALLOW_SYMLINKS").is_none() {
            flags |= nix::libc::O_NOFOLLOW;
        }
        options.custom_flags(flags);
    }
    match options.open(path) {
        Ok(file) if file.metadata()?.is_file() => Ok(Some(file)),
        Ok(_) => Err(invalid("persistence database is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn unrecognised_header() -> io::Error {
    // An unidentified native file may be an encrypted file with a damaged
    // header. Only identified plaintext can be considered for auto-recovery.
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unrecognised plaintext MQExtended persistence header or version",
    )
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use crate::{BrokerConfig, inbox::MAX_MESSAGE_AGE, state::State};

    #[test]
    fn encrypted_snapshot_restores_and_resaves_a_multiframe_publication() {
        const MARKER: &[u8] = b"retain-this-private-payload";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.mqx");
        let key = DataKey::new(&[17; 32]);
        let payload = Bytes::from(MARKER.repeat(6000));
        let state = PersistentState {
            messages: vec![Arc::new(Message {
                source: Publisher {
                    id: "publisher".into(),
                    username: None,
                    security: 1,
                    dynamic_security: None,
                    external: None,
                    device_target: None,
                },
                topic: "private/topic".into(),
                payload: payload.clone(),
                qos: QoS::AtLeastOnce,
                retain: true,
                properties: Vec::new(),
                expires: None,
                broker_expires: None,
            })],
            retained: vec![0],
            ..PersistentState::default()
        };
        let read = || {
            PersistentState::read_encrypted_snapshot(&path, &key)
                .unwrap()
                .unwrap()
        };
        let disk_bytes = || {
            assert!(!path.with_extension("mqx.new").exists());
            let bytes = fs::read(&path).unwrap();
            assert!(!bytes.windows(MARKER.len()).any(|window| window == MARKER));
            bytes
        };

        state.write_encrypted_snapshot(&path, &key).unwrap();
        let before = disk_bytes();
        let restored = read();
        assert_eq!(restored.counts().retained, 1);
        assert_eq!(restored.messages[restored.retained[0]].payload, payload);
        restored.write_encrypted_snapshot(&path, &key).unwrap();
        assert_ne!(disk_bytes(), before);
        assert_eq!(read().messages[0].payload, payload);
    }

    #[test]
    fn native_snapshot_rejects_duplicate_expiring_sessions() {
        let session = PersistentSession {
            publisher: Publisher {
                id: "duplicate".into(),
                username: None,
                security: 0,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            last_mid: 0,
            expiry_interval: None,
            expires: Some(Duration::from_secs(30)),
            bridge: None,
            subscriptions: Vec::new(),
            outgoing: Vec::new(),
            incoming: Vec::new(),
        };
        let state = PersistentState {
            sessions: vec![session.clone(), session],
            ..PersistentState::default()
        };
        let bytes = rmp_serde::to_vec(&state).unwrap();
        let error = PersistentState::decode_snapshot(bytes.as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("duplicate persisted client ID"));
    }

    #[test]
    fn native_message_deadlines_survive_restart_without_refreshing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.mqx");
        let known = Duration::from_secs(100);
        let first_restore = Duration::from_secs(200);
        let short = first_restore + Duration::from_secs(10);
        let stamped = known + MAX_MESSAGE_AGE + Duration::from_secs(10);
        let fallback = first_restore + MAX_MESSAGE_AGE;
        let publisher = |id: &str| Publisher {
            id: id.into(),
            username: None,
            security: 1,
            dynamic_security: None,
            external: None,
            device_target: None,
        };
        let message = |topic: &str, expires, broker_expires| {
            Arc::new(Message {
                source: publisher("source"),
                topic: topic.into(),
                payload: Bytes::from_static(b"payload"),
                qos: QoS::ExactlyOnce,
                retain: true,
                properties: Vec::new(),
                expires,
                broker_expires,
            })
        };
        let session = |id| PersistentSession {
            publisher: publisher(id),
            last_mid: 5,
            expiry_interval: None,
            expires: None,
            bridge: None,
            subscriptions: Vec::new(),
            outgoing: (0..4)
                .map(|message| PersistentOutgoing {
                    message: Some(message),
                    id: PacketId::new(message as u16 + 1),
                    qos: QoS::AtLeastOnce,
                    retain: false,
                    dup: false,
                    release: false,
                    queued: true,
                    identifier: 0,
                })
                .collect(),
            incoming: vec![(PacketId::new(5).unwrap(), Some(0))],
        };
        let legacy = PersistentState {
            messages: vec![
                message("dated", None, None),
                message("undated", Some(fallback + MAX_MESSAGE_AGE), None),
                message("short", Some(short), None),
                message("stamped", None, Some(stamped)),
            ],
            retained: vec![0, 1, 2, 3],
            retained_store_times: vec![(0, known), (3, first_restore)],
            sessions: vec![session("a"), session("b")],
            ..PersistentState::default()
        };
        legacy.write_snapshot(&path).unwrap();
        let read = || PersistentState::read_snapshot(&path).unwrap().unwrap();
        let restore = |now| {
            let mut state = State::new(Arc::new(BrokerConfig::default()));
            assert!(state.restore_persistence(read(), now));
            state
        };
        assert!(read().needs_message_age_upgrade());
        let first = restore(first_restore);
        let upgraded = first.persistent_snapshot(first_restore);
        assert_eq!(upgraded.counts().client_messages, 10);
        let deadlines: HashMap<_, _> = upgraded
            .messages
            .iter()
            .map(|msg| (msg.topic.as_ref(), (msg.expires, msg.broker_expires)))
            .collect();
        assert_eq!(
            deadlines,
            HashMap::from([
                ("dated", (None, Some(known + MAX_MESSAGE_AGE))),
                ("undated", (Some(fallback), Some(fallback))),
                ("short", (Some(short), Some(fallback))),
                ("stamped", (None, Some(stamped))),
            ])
        );
        upgraded.write_snapshot(&path).unwrap();
        assert!(!read().needs_message_age_upgrade());
        for (now, messages, references) in [
            (short + Duration::from_secs(1), 3, 8),
            (known + MAX_MESSAGE_AGE, 2, 6),
            (stamped, 1, 4),
            (fallback, 0, 2),
        ] {
            // Compare saving aged state with restoring the untouched file.
            for state in [&first, &restore(now)] {
                let counts = state.persistent_snapshot(now).counts();
                assert_eq!(counts.messages, messages);
                assert_eq!(counts.retained, messages);
                assert_eq!(counts.client_messages, references);
            }
        }
    }

    #[test]
    fn snapshot_save_recovers_only_its_fixed_staging_path() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let native = dir.join("mosquitto.db.mqx");
        let staged = dir.join("mosquitto.db.mqx.new");
        fs::write(&staged, b"incomplete image").unwrap();
        let unrelated = [
            dir.join("mosquitto.db.new"),
            dir.join("other.db.mqx.new"),
            dir.join(".tmpAb12Xy"),
        ];
        for path in &unrelated {
            fs::write(path, b"unrelated file").unwrap();
        }

        let state = PersistentState::default();
        state.write_snapshot(&native).unwrap();
        assert!(PersistentState::read_snapshot(&native).unwrap().is_some());
        assert!(!staged.exists());
        for path in &unrelated {
            assert_eq!(fs::read(path).unwrap(), b"unrelated file");
        }

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&unrelated[0], &staged).unwrap();
            state.write_snapshot(&native).unwrap();
            assert!(!staged.is_symlink());
            assert_eq!(fs::read(&unrelated[0]).unwrap(), b"unrelated file");
        }
    }
}
