// The Raft storage integration follows OpenRaft's examples/log-wal (MIT OR Apache-2.0).
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::fmt::Debug;
use std::io;
use std::ops::{Bound, RangeBounds};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use mqx_atrest::{DataKey, OVERHEAD};
use openraft::alias::{EntryOf, VoteOf};
use openraft::entry::RaftEntry;
use openraft::storage::{IOFlushed, RaftLogStorage};
use openraft::vote::RaftVote;
use openraft::{LogIdOptionExt, LogState, RaftLogReader};
use raft_log::api::raft_log_writer::RaftLogWriter;
use raft_log::codeq::{Decode, Encode, OffsetWriter};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{RwLock, RwLockMappedWriteGuard, RwLockReadGuard, RwLockWriteGuard, oneshot};

use crate::at_rest::denied;
use crate::node::{LogId, Types};
use crate::snapshot::prepare_dir;
use crate::transport::{decode, invalid_data};
use crate::version;

type Entry = EntryOf<Types>;
type Vote = VoteOf<Types>;

// MessagePack's reserved tag and reserved schema 0 distinguish ciphertext
// from the tagged logical ENTRY encoding.
const ENCRYPTED_ENTRY: &[u8] = b"\xc1\x00\x00";
const ENTRY_VERSION: u16 = 2;

/// Metrics for the open WAL, reset when the node restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalMetrics {
    /// Entries accepted for append, including Raft control and lease entries.
    pub appended_entries: u64,
    /// Append callbacks still waiting for the WAL worker.
    pub pending_appends: usize,
    /// Age of the oldest such append, or zero when none are pending.
    pub oldest_pending: Duration,
    /// Filesystem-sync batches attempted by the WAL worker. A batch spanning
    /// multiple WAL files can sync more than one file.
    pub sync_batches: u64,
    /// Total time spent syncing WAL files.
    pub sync_time: Duration,
    /// Longest filesystem-sync phase of a completed batch.
    pub sync_max: Duration,
    /// Longest file-write phase of a completed batch.
    pub write_max: Duration,
    /// Longest wait from enqueue to the start of writing, including group wait.
    pub queue_wait_max: Duration,
}

// The WAL completes append callbacks in enqueue order, including grouped syncs.
type Pending = Arc<Mutex<VecDeque<Instant>>>;

struct Inner {
    log: raft_log::RaftLog<WalTypes>,
    pending: Pending,
    pending_commit: Option<LogId>,
    appended_entries: u64,
    truncations: u64,
}

impl Inner {
    fn record_commit(&mut self) -> io::Result<()> {
        if let Some(id) = self.pending_commit.take() {
            self.log.commit(Packed(id))?;
        }
        Ok(())
    }
}

struct Lookahead {
    id: LogId,
    body: EntryBytes,
    truncations: u64,
}

impl Clone for Wal {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            append_budget: self.append_budget,
            key: self.key.clone(),
            term_floor: self.term_floor,
            lookahead: None,
        }
    }
}

pub(crate) struct Wal {
    inner: Arc<RwLock<Option<Inner>>>,
    append_budget: usize,
    key: Option<DataKey>,
    term_floor: Option<u64>,
    lookahead: Option<Lookahead>,
}

impl Wal {
    pub(crate) fn open(
        path: &Path,
        max_append_size: usize,
        key: Option<DataKey>,
    ) -> io::Result<Self> {
        let dir = path
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WAL path is not UTF-8"))?;
        prepare_dir(path, true)?;
        let mut config = raft_log::Config {
            log_cache_capacity: Some(32 * 1024 * 1024),
            ..raft_log::Config::new(dir)
        };
        config.wal.chunk_max_size = Some(16 * 1024 * 1024);
        config.wal.chunk_max_records = Some(8192);
        config.wal.read_buffer_size = Some(64 * 1024);
        // The WAL worker synchronizes a bounded FIFO group and invokes each
        // IOFlushed callback only once the group is durable.
        config.wal.flush_batch_wait = Some(Duration::from_micros(200));
        config.wal.flush_batch_max_items = Some(64);
        Self::open_config(config, max_append_size, key)
    }

    fn open_config(
        mut config: raft_log::Config,
        max_append_size: usize,
        key: Option<DataKey>,
    ) -> io::Result<Self> {
        if key.is_some() {
            // An incomplete ciphertext body and a shortened record cannot
            // be distinguished from tampering. Do not truncate such a tail.
            config.wal.truncate_incomplete_record = Some(false);
        }
        let log = raft_log::RaftLog::<WalTypes>::open(Arc::new(config))?;
        if let Some(key) = &key {
            // Authenticate all still-addressable entries, even an uncommitted
            // suffix that OpenRaft might not immediately apply on restart.
            for record in log.read(0, u64::MAX) {
                let (id, bytes) = record?;
                bytes.open(id.0, key)?.payload()?;
            }
        } else if let Some(record) = log.read(0, u64::MAX).next() {
            // This also fences key removal if the storage mode marker was
            // lost. A valid store never mixes plaintext and encrypted entries.
            let (_, bytes) = record?;
            bytes.logical_len(false)?;
        }
        Ok(Self {
            inner: Arc::new(RwLock::new(Some(Inner {
                log,
                pending: Pending::default(),
                pending_commit: None,
                appended_entries: 0,
                truncations: 0,
            }))),
            append_budget: max_append_size - crate::transport::MAX_CONTROL_FRAME,
            key,
            term_floor: None,
            lookahead: None,
        })
    }

    /// Check for preexisting Raft state on the blocking startup thread.
    pub(crate) fn has_raft_state(&self) -> bool {
        self.inner.blocking_read().as_ref().is_some_and(|inner| {
            let state = inner.log.log_state();
            state.vote().is_some() || state.last().is_some() || state.committed().is_some()
        })
    }

    pub(crate) fn with_term_floor(mut self, term: Option<u64>) -> Self {
        self.term_floor = term;
        self
    }

    pub(crate) async fn metrics(&self) -> io::Result<WalMetrics> {
        let inner = self.read().await?;
        // raft-log exposes the worker's counters only through its full stats.
        // Counting flush callbacks does not account for syncs during rotation.
        let flush = inner.log.stat().flush_metrics;
        let pending = inner.pending.lock().unwrap();
        Ok(WalMetrics {
            appended_entries: inner.appended_entries,
            pending_appends: pending.len(),
            oldest_pending: pending.front().map_or(Duration::ZERO, Instant::elapsed),
            sync_batches: flush.sync_batch_count,
            sync_time: Duration::from_micros(flush.sync_us),
            sync_max: Duration::from_micros(flush.sync_max_us),
            write_max: Duration::from_micros(flush.write_max_us),
            queue_wait_max: Duration::from_micros(flush.queued_wait_max_us),
        })
    }

    pub(crate) async fn close(self) -> io::Result<()> {
        let inner = self.inner.write().await.take();
        tokio::task::spawn_blocking(move || {
            if let Some(mut inner) = inner {
                // A clean restart can replay up to the last observed commit
                // without waiting for the next leader to reaffirm it.
                inner.record_commit()?;
                let (tx, rx) = oneshot::channel();
                inner.log.flush(true, Some(Flushed::Await(tx)))?;
                rx.blocking_recv().map_err(io::Error::other)??;
            }
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn read(&self) -> io::Result<RwLockReadGuard<'_, Inner>> {
        RwLockReadGuard::try_map(self.inner.read().await, Option::as_ref)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    async fn write(&self) -> io::Result<RwLockMappedWriteGuard<'_, Inner>> {
        RwLockWriteGuard::try_map(self.inner.write().await, Option::as_mut)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

impl RaftLogReader<Types> for Wal {
    async fn try_get_log_entries<R>(&mut self, range: R) -> io::Result<Vec<Entry>>
    where
        R: RangeBounds<u64> + Clone + Debug + Send,
    {
        let start = match range.start_bound() {
            Bound::Included(&n) => n,
            Bound::Excluded(&n) => n.saturating_add(1),
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(&n) => n.saturating_add(1),
            Bound::Excluded(&n) => n,
            Bound::Unbounded => u64::MAX,
        };
        let inner = self.read().await?;
        if start >= end {
            return Ok(Vec::new());
        }
        inner
            .log
            .read(start, end)
            .map(|item| {
                let (id, body) = item?;
                body.entry(id.0, self.key.as_ref())
            })
            .collect()
    }

    async fn limited_get_log_entries(&mut self, start: u64, end: u64) -> io::Result<Vec<Entry>> {
        let previous = self.lookahead.take();
        let (entries, lookahead) = {
            let inner = self.read().await?;
            if start >= end {
                return Ok(Vec::new());
            }
            // The previous RPC may have stopped just before this entry. A
            // suffix truncation can replace it; a purge makes it unreadable.
            let cached = previous.filter(|item| {
                item.id.index == start
                    && item.truncations == inner.truncations
                    && inner
                        .log
                        .log_state()
                        .purged()
                        .is_none_or(|id| id.0.index < start)
            });
            let read_start = start + u64::from(cached.is_some());
            let cached = cached.map(|item| Ok::<_, io::Error>((item.id, item.body)));
            let mut remaining = self.append_budget;
            let mut entries = Vec::new();
            let mut lookahead = None;
            let records = inner.log.read(read_start, end).map(|item| {
                let (id, body) = item?;
                Ok((id.0, body))
            });
            for item in cached.into_iter().chain(records) {
                let (id, body) = item?;
                let len = body.logical_len(self.key.is_some())?;
                if !entries.is_empty() && len > remaining {
                    // Keep at most one frame's worth per reader. In particular,
                    // don't retain oversized entries from an older configuration.
                    if len <= self.append_budget {
                        lookahead = Some(Lookahead {
                            id,
                            body,
                            truncations: inner.truncations,
                        });
                    }
                    break;
                }
                entries.push(body.entry(id, self.key.as_ref())?);
                remaining = remaining.saturating_sub(len);
                if remaining == 0 {
                    break;
                }
            }
            (entries, lookahead)
        };
        self.lookahead = lookahead;
        Ok(entries)
    }

    async fn read_vote(&mut self) -> io::Result<Option<Vote>> {
        let vote = self.read().await?.log.log_state().vote().map(|vote| vote.0);
        // A fork has no saved vote. Seed the first election above its snapshot
        // term without granting a vote to any real member (node IDs are positive).
        Ok(vote.or_else(|| self.term_floor.map(|term| Vote::new(term, 0))))
    }
}

impl RaftLogStorage<Types> for Wal {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> io::Result<LogState<Types>> {
        let log = self.read().await?;
        let state = log.log.log_state();
        Ok(LogState {
            last_purged_log_id: state.purged().map(|id| id.0),
            last_log_id: state.last().map(|id| id.0),
        })
    }

    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        {
            let mut log = self.write().await?;
            log.record_commit()?;
            log.log.save_vote(StoredVote(*vote))?;
            log.log.flush(true, Some(Flushed::Await(tx)))?;
        }
        rx.await.map_err(io::Error::other)?
    }

    async fn save_committed(&mut self, committed: Option<LogId>) -> io::Result<()> {
        if let Some(id) = committed {
            let mut inner = self.write().await?;
            let persisted = inner.log.log_state().committed().map(|id| id.0);
            if Some(id) > inner.pending_commit.max(persisted) {
                // Commit progress is recoverable from Raft after a power loss.
                // Coalesce monotonic markers until the next required sync.
                inner.pending_commit = Some(id);
            }
        }
        Ok(())
    }

    async fn read_committed(&mut self) -> io::Result<Option<LogId>> {
        let inner = self.read().await?;
        Ok(inner
            .pending_commit
            .max(inner.log.log_state().committed().map(|id| id.0)))
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<Types>) -> io::Result<()>
    where
        I: IntoIterator<Item = Entry> + Send,
    {
        let encoded = entries
            .into_iter()
            .map(|entry| {
                let body = version::encode(&entry, ENTRY_VERSION)?;
                let id = entry.log_id();
                let body = match &self.key {
                    Some(key) => EntryBytes::seal(id, key, &body)?,
                    None => EntryBytes::Plain(body),
                };
                Ok((Packed(id), body))
            })
            .collect::<io::Result<smallvec::SmallVec<[_; 1]>>>()?;
        let mut log = self.write().await?;
        log.record_commit()?;
        let count = encoded.len() as u64;
        log.log.append(encoded)?;
        let pending = log.pending.clone();
        pending.lock().unwrap().push_back(Instant::now());
        if let Err(error) = log.log.flush(true, Some(Flushed::Raft(callback, pending))) {
            log.pending.lock().unwrap().pop_back();
            return Err(error);
        }
        log.appended_entries = log.appended_entries.saturating_add(count);
        Ok(())
    }

    async fn truncate_after(&mut self, last: Option<LogId>) -> io::Result<()> {
        let rx = {
            let mut log = self.write().await?;
            let first_removed = last.next_index();
            if first_removed >= log.log.log_state().last().map(|id| id.0).next_index() {
                return Ok(());
            }
            log.record_commit()?;
            log.log.truncate(first_removed)?;
            log.truncations += 1;
            // OpenRaft can publish a snapshot after truncating a conflicting
            // suffix, without an intervening append. Persist the truncation
            // before that snapshot can become the recovery point.
            let (tx, rx) = oneshot::channel();
            log.log.flush(true, Some(Flushed::Await(tx)))?;
            rx
        };
        rx.await.map_err(io::Error::other)?
    }

    async fn purge(&mut self, id: LogId) -> io::Result<()> {
        let mut log = self.write().await?;
        if id.index >= log.log.log_state().purged().map(|id| id.0).next_index() {
            log.record_commit()?;
            log.log.purge(Packed(id))?;
            // raft-log only deletes obsolete chunk files after the covering purge is durable.
            log.log.flush(true, None)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct WalTypes;

impl raft_log::Types for WalTypes {
    type LogId = Packed<LogId>;
    type LogPayload = EntryBytes;
    type Vote = StoredVote;
    type Callback = Flushed;
    type UserData = Packed<()>;

    fn log_index(id: &Self::LogId) -> u64 {
        id.0.index
    }

    fn payload_size(payload: &Self::LogPayload) -> u64 {
        match payload {
            EntryBytes::Plain(body) => body.len() as u64,
            EntryBytes::Encrypted(body) => (ENCRYPTED_ENTRY.len() + body.len()) as u64,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EntryBytes {
    Plain(Bytes),
    Encrypted(Bytes),
}

impl EntryBytes {
    fn seal(id: LogId, key: &DataKey, body: &[u8]) -> io::Result<Self> {
        Ok(Self::Encrypted(key.seal(&entry_aad(id), body)?.into()))
    }

    fn open(self, id: LogId, key: &DataKey) -> io::Result<Self> {
        let Self::Encrypted(sealed) = self else {
            return Err(denied("plaintext cluster WAL entry in an encrypted store"));
        };
        let aad = entry_aad(id);
        let plain = match sealed.try_into_mut() {
            Ok(mut body) => {
                // A cold read owns this allocation. Cached data is shared and
                // must stay sealed for other readers.
                let plain = key.open_in_place(&aad, &mut body)?;
                body.truncate(plain.end);
                body.advance(plain.start);
                body.freeze()
            }
            Err(shared) => key.open(&aad, &shared)?.into(),
        };
        Ok(Self::Plain(plain))
    }

    fn logical_len(&self, encrypted: bool) -> io::Result<usize> {
        match self {
            Self::Plain(body) if !encrypted => Ok(body.len()),
            Self::Encrypted(body) if encrypted => Ok(body.len() - OVERHEAD),
            Self::Plain(_) => Err(denied("plaintext cluster WAL entry in an encrypted store")),
            Self::Encrypted(_) => Err(denied(
                "encrypted cluster WAL entry requires an at-rest key",
            )),
        }
    }

    fn payload(&self) -> io::Result<&[u8]> {
        let Self::Plain(body) = self else {
            return Err(denied(
                "encrypted cluster WAL entry requires an at-rest key",
            ));
        };
        let (version, payload) = version::split(body, "WAL entry").map_err(invalid_data)?;
        match version {
            ENTRY_VERSION => Ok(payload),
            _ => Err(io::Error::other(version::unsupported(
                "WAL entry",
                version,
                (ENTRY_VERSION, ENTRY_VERSION),
            ))),
        }
    }

    fn entry(self, id: LogId, key: Option<&DataKey>) -> io::Result<Entry> {
        if let Some(key) = key {
            let entry: Entry = decode(self.open(id, key)?.payload()?)?;
            if entry.log_id() != id {
                return Err(denied(
                    "encrypted cluster WAL entry does not match its log id",
                ));
            }
            Ok(entry)
        } else {
            decode(self.payload()?)
        }
    }
}

fn entry_aad(id: LogId) -> [u8; 32] {
    let mut aad = [0; 32];
    aad[..8].copy_from_slice(b"MQXWAL1\0");
    aad[8..16].copy_from_slice(&id.leader_id.term.to_be_bytes());
    aad[16..24].copy_from_slice(&id.leader_id.node_id.to_be_bytes());
    aad[24..].copy_from_slice(&id.index.to_be_bytes());
    aad
}

impl Encode for EntryBytes {
    fn encode<W: io::Write>(&self, mut writer: W) -> io::Result<usize> {
        let (prefix, body) = match self {
            Self::Plain(body) => (&[][..], body),
            Self::Encrypted(body) => (ENCRYPTED_ENTRY, body),
        };
        let len = u32::try_from(prefix.len() + body.len()).map_err(invalid_data)?;
        writer.write_all(&len.to_be_bytes())?;
        writer.write_all(prefix)?;
        writer.write_all(body)?;
        Ok(4 + len as usize)
    }
}

impl Decode for EntryBytes {
    fn decode<R: io::Read>(reader: R) -> io::Result<Self> {
        let bytes = Bytes::from(Vec::<u8>::decode(reader)?);
        if bytes.starts_with(ENCRYPTED_ENTRY) {
            let sealed = bytes.slice(ENCRYPTED_ENTRY.len()..);
            if sealed.len() < OVERHEAD {
                return Err(denied("truncated encrypted cluster WAL entry"));
            }
            Ok(Self::Encrypted(sealed))
        } else {
            let entry = Self::Plain(bytes);
            entry.payload()?;
            Ok(entry)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Packed<T>(T);

impl<T: Serialize> Encode for Packed<T> {
    fn encode<W: io::Write>(&self, writer: W) -> io::Result<usize> {
        let mut writer = OffsetWriter::new(writer);
        rmp_serde::encode::write_named(&mut writer, &self.0).map_err(invalid_data)?;
        Ok(writer.offset())
    }
}

impl<T: DeserializeOwned> Decode for Packed<T> {
    fn decode<R: io::Read>(reader: R) -> io::Result<Self> {
        rmp_serde::from_read(reader)
            .map(Self)
            .map_err(|error| match error {
                // The WAL distinguishes an interrupted final write from invalid data.
                rmp_serde::decode::Error::InvalidMarkerRead(io)
                | rmp_serde::decode::Error::InvalidDataRead(io) => io,
                other => invalid_data(other),
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredVote(Vote);

impl PartialOrd for StoredVote {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        RaftVote::partial_cmp(&self.0, &other.0)
    }
}

impl Encode for StoredVote {
    fn encode<W: io::Write>(&self, writer: W) -> io::Result<usize> {
        Packed(self.0).encode(writer)
    }
}

impl Decode for StoredVote {
    fn decode<R: io::Read>(reader: R) -> io::Result<Self> {
        Ok(Self(Packed::<Vote>::decode(reader)?.0))
    }
}

enum Flushed {
    Raft(IOFlushed<Types>, Pending),
    Await(oneshot::Sender<io::Result<()>>),
}

impl raft_log::Callback for Flushed {
    fn send(self, result: io::Result<()>) {
        match self {
            Self::Raft(callback, pending) => {
                pending.lock().unwrap().pop_front();
                callback.io_completed(result);
            }
            Self::Await(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use openraft::type_config::TypeConfigExt;

    use super::*;
    use crate::node::Leadership;

    #[tokio::test]
    async fn vote_and_append_acknowledge_only_after_sync() {
        let dir = tempfile::tempdir().unwrap();
        let mut wal = Wal::open(dir.path(), crate::DEFAULT_MAX_APPEND_SIZE, None).unwrap();
        let initial = wal.metrics().await.unwrap();
        let vote = Vote::new_committed(1, 1);
        wal.save_vote(&vote).await.unwrap();
        let voted = wal.metrics().await.unwrap();
        assert!(voted.sync_batches > initial.sync_batches);
        assert!(voted.sync_time >= initial.sync_time);
        assert!(voted.sync_max <= voted.sync_time);

        let log_id = LogId::new(
            Leadership {
                term: 1,
                node_id: 1,
            },
            0,
        );
        let (tx, rx) = Types::oneshot();
        wal.append(
            [Entry {
                log_id,
                payload: openraft::alias::EntryPayloadOf::<Types>::Blank,
            }],
            IOFlushed::signal(tx),
        )
        .await
        .unwrap();
        rx.await.unwrap().unwrap();
        let appended = wal.metrics().await.unwrap();
        assert_eq!(appended.appended_entries, 1);
        assert_eq!(appended.pending_appends, 0);
        assert_eq!(appended.oldest_pending, Duration::ZERO);
        assert!(appended.sync_batches > voted.sync_batches);
        assert!(appended.sync_time >= voted.sync_time);
        assert!(appended.sync_max >= voted.sync_max);
        assert!(appended.sync_max <= appended.sync_time);
        assert!(appended.write_max >= voted.write_max);
        assert!(appended.queue_wait_max >= voted.queue_wait_max);
        wal.close().await.unwrap();
    }

    #[tokio::test]
    async fn commit_updates_write_only_the_highest_marker_with_the_next_vote() {
        let dir = tempfile::tempdir().unwrap();
        let mut wal = Wal::open(dir.path(), crate::DEFAULT_MAX_APPEND_SIZE, None).unwrap();
        let leader = Leadership {
            term: 1,
            node_id: 1,
        };
        let ids = [LogId::new(leader, 0), LogId::new(leader, 1)];
        let (tx, rx) = Types::oneshot();
        wal.append(
            ids.map(|log_id| Entry {
                log_id,
                payload: openraft::alias::EntryPayloadOf::<Types>::Blank,
            }),
            IOFlushed::signal(tx),
        )
        .await
        .unwrap();
        rx.await.unwrap().unwrap();
        let before = wal.read().await.unwrap().log.stat();
        for id in [ids[0], ids[1], ids[0], ids[1]] {
            wal.save_committed(Some(id)).await.unwrap();
        }
        assert_eq!(wal.read_committed().await.unwrap(), Some(ids[1]));
        let pending = wal.read().await.unwrap().log.stat();
        assert_eq!(
            pending.open_chunk.records_count,
            before.open_chunk.records_count
        );
        assert_eq!(
            pending.flush_metrics.sync_batch_count,
            before.flush_metrics.sync_batch_count
        );

        wal.save_vote(&Vote::new(2, 1)).await.unwrap();
        let stored = wal.read().await.unwrap().log.stat();
        assert_eq!(
            stored.open_chunk.records_count,
            before.open_chunk.records_count + 2
        );
        assert_eq!(
            stored.open_chunk.log_state.committed().map(|id| id.0),
            Some(ids[1])
        );
        assert_eq!(
            stored.flush_metrics.sync_batch_count,
            before.flush_metrics.sync_batch_count + 1
        );
        wal.close().await.unwrap();
    }

    #[tokio::test]
    async fn conflicting_suffix_is_truncated_before_a_snapshot_can_be_published() {
        let dir = tempfile::tempdir().unwrap();
        let mut wal = Wal::open(dir.path(), crate::DEFAULT_MAX_APPEND_SIZE, None).unwrap();
        let id = |term, index| LogId::new(Leadership { term, node_id: 1 }, index);
        let kept = id(1, 0);
        let (tx, rx) = Types::oneshot();
        wal.append(
            [kept, id(2, 1), id(2, 2)].map(|log_id| Entry {
                log_id,
                payload: openraft::alias::EntryPayloadOf::<Types>::Blank,
            }),
            IOFlushed::signal(tx),
        )
        .await
        .unwrap();
        rx.await.unwrap().unwrap();
        wal.save_committed(Some(kept)).await.unwrap();
        let initial = wal.metrics().await.unwrap();
        wal.truncate_after(Some(kept)).await.unwrap();
        assert!(wal.metrics().await.unwrap().sync_batches > initial.sync_batches);

        // Capture the disk image immediately, without letting shutdown or a
        // later purge flush the removed suffix out of the WAL.
        let copied = tempfile::tempdir().unwrap();
        for entry in dir.path().read_dir().unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), copied.path().join(entry.file_name())).unwrap();
        }
        let mut reopened = Wal::open(copied.path(), crate::DEFAULT_MAX_APPEND_SIZE, None).unwrap();
        assert_eq!(
            reopened.get_log_state().await.unwrap().last_log_id,
            Some(kept)
        );
        assert_eq!(reopened.read_committed().await.unwrap(), Some(kept));
        assert!(reopened.try_get_log_entries(1..).await.unwrap().is_empty());
        reopened.close().await.unwrap();
        wal.close().await.unwrap();
    }

    fn app_entry(term: u64, index: u64) -> Entry {
        Entry {
            log_id: LogId::new(Leadership { term, node_id: 1 }, index),
            payload: openraft::alias::EntryPayloadOf::<Types>::Normal(crate::node::Command::App(
                vec![term as u8; 128].into(),
            )),
        }
    }

    async fn append_flushed<const N: usize>(wal: &mut Wal, entries: [Entry; N]) {
        let (tx, rx) = Types::oneshot();
        wal.append(entries, IOFlushed::signal(tx)).await.unwrap();
        rx.await.unwrap().unwrap();
    }

    async fn cold_wal(path: &Path, budget_padding: usize, key: Option<DataKey>) -> Wal {
        let mut config = raft_log::Config::new(path.to_str().unwrap());
        // One append per chunk. Force the records out of the upstream cache so
        // its miss counter measures positional reads instead of cache lookups.
        config.wal.chunk_max_records = Some(2);
        let budget = version::encode(&app_entry(1, 0), ENTRY_VERSION)
            .unwrap()
            .len()
            + budget_padding;
        let mut wal =
            Wal::open_config(config, budget + crate::transport::MAX_CONTROL_FRAME, key).unwrap();
        append_flushed(&mut wal, [0, 1, 2].map(|index| app_entry(1, index))).await;
        {
            let inner = wal.read().await.unwrap();
            inner.log.wait_worker_idle().unwrap();
            inner.log.drain_cache_evictable();
        }
        wal
    }

    async fn cache_misses(wal: &Wal) -> u64 {
        wal.read().await.unwrap().log.stat().payload_cache_miss
    }

    #[tokio::test]
    async fn byte_limited_reads_reuse_the_cold_boundary_record() {
        for key in [None, Some(DataKey::new(&[4; 32]))] {
            let dir = tempfile::tempdir().unwrap();
            let mut wal = cold_wal(dir.path(), 1, key).await;
            let mut reader = wal.get_log_reader().await;
            for (start, misses) in [(0, 2), (1, 3), (2, 3)] {
                let entries = reader.limited_get_log_entries(start, 3).await.unwrap();
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].log_id, app_entry(1, start).log_id);
                assert_eq!(cache_misses(&wal).await, misses);
            }
            wal.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_exact_byte_budget_does_not_fetch_the_next_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut wal = cold_wal(dir.path(), 0, None).await;
        let entries = wal.limited_get_log_entries(0, 3).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(cache_misses(&wal).await, 1);
        wal.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_saved_boundary_does_not_hide_truncation_or_purge() {
        let dir = tempfile::tempdir().unwrap();
        let mut wal = cold_wal(dir.path(), 1, None).await;
        let mut reader = wal.get_log_reader().await;
        let old = app_entry(1, 0).log_id;
        let replacement = app_entry(2, 1).log_id;
        reader.limited_get_log_entries(0, 3).await.unwrap();

        wal.truncate_after(Some(old)).await.unwrap();
        append_flushed(&mut wal, [app_entry(2, 1), app_entry(2, 2)]).await;
        let entries = reader.limited_get_log_entries(1, 3).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].log_id, replacement);

        wal.purge(app_entry(2, 2).log_id).await.unwrap();
        assert!(
            reader
                .limited_get_log_entries(2, 3)
                .await
                .unwrap()
                .is_empty()
        );
        wal.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_first_entry_larger_than_the_current_budget_still_makes_progress() {
        let dir = tempfile::tempdir().unwrap();
        let mut wal = cold_wal(dir.path(), 0, None).await;
        wal.append_budget -= 1;
        let entries = wal.limited_get_log_entries(0, 3).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].log_id, app_entry(1, 0).log_id);
        assert_eq!(cache_misses(&wal).await, 1);
        wal.close().await.unwrap();
    }

    #[test]
    fn refuses_untagged_and_other_wal_envelopes_before_deserializing_entry() {
        for (bytes, expected) in [
            (
                Bytes::from_static(b"\x00"),
                "missing or truncated WAL entry version",
            ),
            (
                version::encode(&0, 1).unwrap(),
                "WAL entry uses state version 1",
            ),
            (
                version::encode(&0, 3).unwrap(),
                "WAL entry uses state version 3",
            ),
        ] {
            let mut record = Vec::new();
            EntryBytes::Plain(bytes).encode(&mut record).unwrap();
            let error = EntryBytes::decode(record.as_slice()).unwrap_err();
            assert!(error.to_string().contains(expected));
        }
    }

    #[test]
    fn encrypted_wal_opens_cold_records_in_place_without_changing_cached_ciphertext() {
        let key = DataKey::new(&[11; 32]);
        let entry = app_entry(1, 0);
        let encoded = version::encode(&entry, ENTRY_VERSION).unwrap();
        let sealed = EntryBytes::seal(entry.log_id, &key, &encoded).unwrap();
        let EntryBytes::Encrypted(ciphertext) = &sealed else {
            unreachable!()
        };
        let start = ciphertext.as_ptr() as usize;
        let allocation = start..start + ciphertext.len();
        let EntryBytes::Plain(shared) = sealed.clone().open(entry.log_id, &key).unwrap() else {
            unreachable!()
        };
        assert_eq!(shared, encoded);
        assert!(!allocation.contains(&(shared.as_ptr() as usize)));
        let EntryBytes::Plain(owned) = sealed.open(entry.log_id, &key).unwrap() else {
            unreachable!()
        };
        assert_eq!(owned, encoded);
        assert!(allocation.contains(&(owned.as_ptr() as usize)));
    }

    #[tokio::test]
    async fn encrypted_wal_keeps_bodies_private_and_authenticates_uncommitted_tail_on_open() {
        use openraft::EntryPayload;

        let dir = tempfile::tempdir().unwrap();
        let key = DataKey::new(&[7; 32]);
        let open = |key| Wal::open(dir.path(), crate::DEFAULT_MAX_APPEND_SIZE, Some(key));
        let sentinel = Bytes::from_static(b"sensitive WAL entry payload not stored in clear");
        let mut entry = app_entry(1, 0);
        entry.payload = EntryPayload::Normal(crate::node::Command::App(sentinel.clone()));
        let mut wal = open(key.clone()).unwrap();
        append_flushed(&mut wal, [entry.clone()]).await;
        wal.close().await.unwrap();
        let mut has_ciphertext = false;
        for file in dir.path().read_dir().unwrap() {
            let file = file.unwrap();
            let bytes = std::fs::read(file.path()).unwrap();
            assert!(
                !bytes
                    .windows(sentinel.len())
                    .any(|part| part == sentinel.as_ref())
            );
            has_ciphertext |= bytes
                .windows(ENCRYPTED_ENTRY.len())
                .any(|part| part == ENCRYPTED_ENTRY);
        }
        assert!(has_ciphertext);
        let error = Wal::open(dir.path(), crate::DEFAULT_MAX_APPEND_SIZE, None)
            .err()
            .expect("a WAL-only backup must not be opened as plaintext");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let error = open(DataKey::new(&[8; 32]))
            .err()
            .expect("wrong WAL key must fail");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let mut wal = open(key).unwrap();
        let restored = wal.try_get_log_entries(..).await.unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].log_id, entry.log_id);
        assert!(
            matches!(&restored[0].payload, EntryPayload::Normal(crate::node::Command::App(body)) if body == &sentinel)
        );
        wal.close().await.unwrap();
    }

    #[test]
    fn encrypted_entries_authenticate_outer_term_node_and_index_and_reject_plaintext() {
        let key = DataKey::new(&[9; 32]);
        let entry = app_entry(1, 0);
        let encoded = version::encode(&entry, ENTRY_VERSION).unwrap();
        let sealed = EntryBytes::seal(entry.log_id, &key, &encoded).unwrap();
        assert_eq!(sealed.logical_len(true).unwrap(), encoded.len());
        assert_eq!(
            sealed
                .clone()
                .entry(entry.log_id, Some(&key))
                .unwrap()
                .log_id,
            entry.log_id
        );
        for wrong_id in [
            app_entry(1, 1).log_id,
            app_entry(2, 0).log_id,
            LogId::new(
                Leadership {
                    term: 1,
                    node_id: 2,
                },
                0,
            ),
        ] {
            assert_eq!(
                sealed
                    .clone()
                    .entry(wrong_id, Some(&key))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert_eq!(
            sealed.clone().entry(entry.log_id, None).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            EntryBytes::Plain(encoded)
                .entry(entry.log_id, Some(&key))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let EntryBytes::Encrypted(ciphertext) = sealed else {
            unreachable!()
        };
        let mut tampered = ciphertext.to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            EntryBytes::Encrypted(tampered.into())
                .entry(entry.log_id, Some(&key))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
