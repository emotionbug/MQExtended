use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, RwLock};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

use bytes::Bytes;
use futures_util::{Stream, TryStreamExt};
use mqx_atrest::DataKey;
use openraft::alias::{
    EntryOf, EntryPayloadOf, MembershipOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf,
};
use openraft::storage::{EntryResponder, RaftStateMachine};
use openraft::{BasicNode, EntryPayload, RaftSnapshotBuilder};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast, watch};
use tokio::time::Instant;

use crate::lease::{LeaseCommand, Leases, Stamp};
use crate::membership::{Desired, MemberRole, MemberStatus, MembershipStatus};
use crate::node::{Command, Leadership, LogId, Types};
use crate::snapshot_file::{SnapshotBody, SnapshotData};
use crate::transport::{decode, encode, invalid_data};
use crate::{NodeEvent, StateMachine, version};

pub(crate) const SNAPSHOT_FILE: &str = "snapshot.mpk";
pub(crate) const RETIRED_FILE: &str = "removed";
const TEMP_FILE_PREFIX: &str = ".mqx-stage-";
const TEMP_FILE_RANDOM_LEN: usize = 6;
// Budget at least two WAL chunks, and amortize rewriting large snapshots
// without making the replay budget unbounded as snapshots grow.
const MIN_SNAPSHOT_BACKLOG: u64 = 32 * 1024 * 1024;
const MAX_SNAPSHOT_BACKLOG: u64 = 256 * 1024 * 1024;
const SNAPSHOT_RETRY_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) type Snapshot = SnapshotOf<Types, SnapshotData>;
pub(crate) type SnapshotMeta = SnapshotMetaOf<Types>;
type StoredMembership = StoredMembershipOf<Types>;

#[derive(Serialize, Deserialize)]
struct MembershipState<L = Leases, D = Desired, R = BTreeSet<u64>> {
    leases: L,
    desired: D,
    retired: R,
}

pub(crate) struct Applied<S> {
    pub(crate) app: S,
    pub(crate) leases: Leases,
    pub(crate) desired: Desired,
    retired: BTreeSet<u64>,
    state_version: u16,
    last_applied: Option<LogId>,
    app_bytes_since_snapshot: u64,
    // Set on every application callback and on restore (which may migrate
    // same-version data). Clear only after our captured revision is durable.
    app_dirty_at: Option<u64>,
    pub(crate) membership: StoredMembership,
    sealed: bool,
}

pub(crate) struct Store<S> {
    pub(crate) state: Arc<RwLock<Applied<S>>>,
    snapshot: Arc<Mutex<Option<Snapshot>>>,
    snapshot_size: Arc<AtomicU64>,
    snapshot_retry: watch::Sender<bool>,
    snapshot_limit: u64,
    dir: Arc<Path>,
    disk_open: Arc<SyncMutex<bool>>,
    pub(crate) events: broadcast::Sender<NodeEvent>,
    pub(crate) status: watch::Sender<MembershipStatus>,
    pub(crate) storage_key: Option<DataKey>,
}

impl<S> Clone for Store<S> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            snapshot: self.snapshot.clone(),
            snapshot_size: self.snapshot_size.clone(),
            snapshot_retry: self.snapshot_retry.clone(),
            snapshot_limit: self.snapshot_limit,
            dir: self.dir.clone(),
            disk_open: self.disk_open.clone(),
            events: self.events.clone(),
            status: self.status.clone(),
            storage_key: self.storage_key.clone(),
        }
    }
}

impl<S: StateMachine> Store<S> {
    pub(crate) fn open(app: S, dir: PathBuf, storage_key: Option<DataKey>) -> io::Result<Self> {
        let mut state = Applied {
            app,
            leases: Leases::new(std::iter::empty()),
            desired: Desired::default(),
            retired: BTreeSet::new(),
            state_version: 0,
            last_applied: None,
            app_bytes_since_snapshot: 0,
            app_dirty_at: None,
            membership: StoredMembership::default(),
            sealed: false,
        };
        let snapshot = match open_private_file(&dir.join(SNAPSHOT_FILE)) {
            Ok(file) => {
                let (meta, snapshot) = SnapshotData::open(file, storage_key.clone())?;
                Some(Snapshot { meta, snapshot })
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        if let Some(snapshot) = &snapshot {
            let control = decode_membership::<S>(&snapshot.snapshot)?;
            state.restore(
                &snapshot.meta,
                control,
                snapshot.snapshot.app_version,
                &snapshot.snapshot.application()?,
            )?;
        }
        let (events, _) = broadcast::channel(256);
        let (status, _) = watch::channel(state.membership_status()?);
        let snapshot_size = snapshot.as_ref().map_or(0, |s| s.snapshot.disk_size());
        Ok(Self {
            state: Arc::new(RwLock::new(state)),
            snapshot: Arc::new(Mutex::new(snapshot)),
            snapshot_size: Arc::new(AtomicU64::new(snapshot_size)),
            snapshot_retry: watch::channel(false).0,
            snapshot_limit: crate::DEFAULT_MAX_SNAPSHOT_SIZE,
            dir: dir.into(),
            disk_open: Arc::new(SyncMutex::new(true)),
            events,
            status,
            storage_key,
        })
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn validate_snapshot(&self, data: &SnapshotData) -> io::Result<()> {
        decode_membership::<S>(data).map(drop)
    }

    pub(crate) fn expire(
        &self,
        stamp: impl FnOnce(Option<Duration>) -> Stamp,
        timeout_ms: u64,
    ) -> (Vec<LeaseCommand>, bool) {
        let state = self.state.read().unwrap();
        let time = state.app.lease_expiry_time();
        (
            state.leases.expired(stamp(time), timeout_ms),
            time.is_some(),
        )
    }

    pub(crate) fn snapshot_backlog_ready(&self) -> bool {
        // This is polled by the storage monitor. Let a build or install finish
        // before rechecking its new baseline, and don't wait on the apply lock.
        let Ok(current) = self.snapshot.try_lock() else {
            return false;
        };
        let size = current.as_ref().map_or(0, |s| s.snapshot.size());
        self.state
            .try_read()
            .is_ok_and(|state| state.app_bytes_since_snapshot >= snapshot_backlog_budget(size))
    }

    pub(crate) fn snapshot_retry_tick(&self) {
        self.snapshot_retry.send_replace(false);
    }

    pub(crate) fn last_applied(&self) -> Option<LogId> {
        self.state.read().unwrap().last_applied
    }

    pub(crate) fn seal(&self) {
        self.state.write().unwrap().sealed = true;
    }

    pub(crate) fn replay_for_fork(&self, entries: Vec<EntryOf<Types>>) -> io::Result<()> {
        let mut state = self.state.write().unwrap();
        for entry in entries {
            let _ = state.apply_entry(&self.status, &self.events, entry, false)?;
        }
        Ok(())
    }

    pub(crate) fn fork_snapshot(
        &self,
        dir: &Path,
        node_id: u64,
        peers: BTreeMap<u64, SocketAddr>,
        term: u64,
    ) -> io::Result<()> {
        let (meta, leases, app, state_version) = {
            let state = &mut *self.state.write().unwrap();
            let index = state.last_applied.map_or(Ok(0), |id| {
                id.index
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("Raft index overflow"))
            })?;
            let term = state
                .last_applied
                .map_or(term, |id| term.max(id.leader_id.term))
                .checked_add(1)
                .ok_or_else(|| invalid_data("Raft term overflow"))?;
            let log_id = LogId::new(Leadership { term, node_id }, index);
            let membership = MembershipOf::<Types>::from(BTreeMap::from([(
                node_id,
                BasicNode {
                    addr: peers[&node_id].to_string(),
                },
            )]));
            let meta = SnapshotMeta {
                last_log_id: Some(log_id),
                last_membership: StoredMembership::new(Some(log_id), membership),
            };
            // Startup seeds can predate a committed membership change. Never
            // replace its peer list while retaining the same generation.
            let fallback = Desired {
                generation: 0,
                peers,
            };
            let desired = if state.desired.peers.is_empty() {
                &fallback
            } else {
                &state.desired
            };
            for &id in desired.peers.keys() {
                state.leases.ensure(id);
            }
            // This is a new snapshot boundary, not a replicated removal.
            let leases = encode(&MembershipState {
                leases: &state.leases,
                desired,
                retired: &state.retired,
            })?;
            (
                meta,
                Bytes::from(leases),
                state.app.snapshot_versioned(state.state_version),
                state.state_version,
            )
        };
        SnapshotData::build(
            dir,
            SNAPSHOT_FILE,
            &meta,
            leases,
            SnapshotBody::Encoded(&app),
            state_version,
            self.storage_key.clone(),
        )?;
        Ok(())
    }

    pub(crate) async fn close(&self) -> io::Result<()> {
        self.snapshot_retry.send_replace(true);
        let disk_open = self.disk_open.clone();
        tokio::task::spawn_blocking(move || *disk_open.lock().unwrap() = false)
            .await
            .map_err(io::Error::other)
    }
}

fn application_data_error(error: crate::ClusterError) -> io::Error {
    match error {
        crate::ClusterError::Io(error) => error,
        crate::ClusterError::Restore(_) => invalid_data(error),
        _ => io::Error::other(error),
    }
}

fn decode_membership<S: StateMachine>(snapshot: &SnapshotData) -> io::Result<MembershipState> {
    if snapshot.app_version != 0 {
        version::check_app::<S>("application snapshot", snapshot.app_version)
            .map_err(io::Error::other)?;
    }
    decode(&snapshot.leases)
}

impl<S: StateMachine> Applied<S> {
    fn membership_status(&self) -> io::Result<MembershipStatus> {
        let membership = self.membership.membership();
        let voters: BTreeSet<_> = membership.voter_ids().collect();
        let members = membership
            .nodes()
            .map(|(&id, node)| {
                Ok((
                    id,
                    MemberStatus {
                        address: node.addr.parse().map_err(invalid_data)?,
                        role: if voters.contains(&id) {
                            MemberRole::Voter
                        } else {
                            MemberRole::Learner
                        },
                        liveness: self.leases.status(id),
                        state_versions: self.leases.versions(id),
                    },
                ))
            })
            .collect::<io::Result<_>>()?;
        Ok(MembershipStatus {
            generation: self.desired.generation,
            desired: self.desired.peers.clone(),
            joint: membership.get_joint_config().len() > 1,
            members,
            retired: self.retired.clone(),
            state_version: self.state_version,
            ..Default::default()
        })
    }

    fn publish_membership(&self, status: &watch::Sender<MembershipStatus>) -> io::Result<()> {
        let next = self.membership_status()?;
        status.send_modify(|state| {
            let error = state.reconciliation_error.take();
            *state = next;
            state.reconciliation_error = error;
        });
        Ok(())
    }

    fn set_state_version(&mut self, next: u16, index: u64) -> io::Result<bool> {
        if next <= self.state_version {
            return Ok(false);
        }
        version::check_app::<S>("cluster", next).map_err(io::Error::other)?;
        tracing::info!(
            previous = self.state_version,
            state_version = next,
            "Cluster state version activated"
        );
        self.state_version = next;
        self.app_dirty_at = Some(index);
        Ok(true)
    }

    fn version_after_advertisements(&self) -> u16 {
        self.leases.active_version(
            self.state_version,
            self.membership.nodes().map(|(&id, _)| id),
        )
    }

    fn restore(
        &mut self,
        meta: &SnapshotMeta,
        control: MembershipState,
        version: u16,
        app: &[u8],
    ) -> io::Result<()> {
        let previous = self.state_version;
        if version < previous {
            return Err(invalid_data(
                "snapshot would decrease the active state version",
            ));
        }
        self.app
            .restore_versioned_with_retired(version, app, &control.retired)
            .map_err(application_data_error)?;
        self.leases = control.leases;
        self.desired = control.desired;
        self.retired = control.retired;
        self.state_version = version;
        if version > previous {
            tracing::info!(
                previous,
                state_version = version,
                "Cluster state version activated"
            );
        }
        self.leases.retain(|id, status| {
            status != crate::NodeStatus::Down || meta.last_membership.get_node(&id).is_some()
        });
        self.last_applied = meta.last_log_id;
        self.app_bytes_since_snapshot = 0;
        self.app_dirty_at = Some(meta.last_log_id.map_or(0, |id| id.index));
        self.membership = meta.last_membership.clone();
        Ok(())
    }

    fn apply_entry(
        &mut self,
        status: &watch::Sender<MembershipStatus>,
        events: &broadcast::Sender<NodeEvent>,
        entry: EntryOf<Types>,
        respond: bool,
    ) -> io::Result<Result<Option<Bytes>, String>> {
        let log_id = entry.log_id;
        let reply = match entry.payload {
            EntryPayloadOf::<Types>::Blank => Ok(None),
            EntryPayload::Membership(membership) => {
                let previous = std::mem::take(&mut self.membership);
                let retired_count = self.retired.len();
                self.retired.extend(
                    previous
                        .nodes()
                        .filter_map(|(&id, _)| membership.get_node(&id).is_none().then_some(id)),
                );
                if self.retired.len() != retired_count {
                    self.app_dirty_at = Some(log_id.index);
                    self.app.on_members_removed(log_id.index, &self.retired);
                }
                // A node can be removed while it is still alive. Keep its
                // lease until Down has run, so its sessions and wills are handled.
                self.leases.retain(|id, status| {
                    status != crate::NodeStatus::Down || membership.get_node(&id).is_some()
                });
                for (&id, _) in membership.nodes() {
                    self.leases.ensure(id);
                }
                self.membership = StoredMembership::new(Some(log_id), membership);
                if self.state_version != 0 {
                    self.set_state_version(self.version_after_advertisements(), log_id.index)?;
                }
                self.publish_membership(status)?;
                Ok(None)
            }
            EntryPayload::Normal(Command::App(body)) => {
                let (tag, payload) =
                    version::command_version::<S>(&body).map_err(application_data_error)?;
                let command = S::decode_command(tag, payload).map_err(application_data_error)?;
                self.app_dirty_at = Some(log_id.index);
                let response = self
                    .app
                    .apply_with_retired(log_id.index, command, &self.retired);
                self.app_bytes_since_snapshot = self
                    .app_bytes_since_snapshot
                    .saturating_add(body.len() as u64);
                if respond {
                    encode(&response)
                        .map(|bytes| Some(bytes.into()))
                        .map_err(|error| error.to_string())
                } else {
                    Ok(None)
                }
            }
            EntryPayload::Normal(
                command @ (Command::Lease(_) | Command::LeaseWithoutAppTime(_)),
            ) => {
                let (command, has_app_time) = match command {
                    Command::Lease(command) => (command, true),
                    Command::LeaseWithoutAppTime(command) => (command, false),
                    _ => unreachable!(),
                };
                let advertised = match command {
                    LeaseCommand::Heartbeat {
                        node_id,
                        versions: (oldest, newest),
                        ..
                    } => {
                        if oldest == 0
                            || oldest > newest
                            || self.membership.get_node(&node_id).is_none()
                            || (self.state_version != 0
                                && !(oldest..=newest).contains(&self.state_version))
                        {
                            self.last_applied = Some(log_id);
                            return Ok(Err(
                                "lease advertisement is incompatible with the active state version"
                                    .into(),
                            ));
                        }
                        Some((node_id, (oldest, newest)))
                    }
                    LeaseCommand::Expire { .. } => None,
                };
                let changed_range =
                    advertised.filter(|&(id, range)| self.leases.versions(id) != Some(range));
                match self.leases.apply(log_id, command) {
                    Ok(event) => {
                        let next = if self.state_version == 0 {
                            advertised.map_or(0, |(_, (_, newest))| newest)
                        } else if changed_range.is_some() || advertised.is_some() && event.is_some()
                        {
                            self.version_after_advertisements()
                        } else {
                            self.state_version
                        };
                        let advanced = self.set_state_version(next, log_id.index)?;
                        if advanced || changed_range.is_some() || event.is_some() {
                            status.send_if_modified(|status| {
                                status.state_version = self.state_version;
                                let mut changed = advanced;
                                if let Some((id, range)) = changed_range
                                    && let Some(member) = status.members.get_mut(&id)
                                {
                                    member.state_versions = Some(range);
                                    changed = true;
                                }
                                if let Some(event) = event
                                    && let Some(member) = status.members.get_mut(&event.node_id)
                                {
                                    member.liveness = event.status;
                                    changed = true;
                                }
                                changed
                            });
                        }
                        if let Some(event) = event {
                            self.app_dirty_at = Some(log_id.index);
                            self.app.on_node_event_with_time(
                                event,
                                has_app_time.then_some(event.occurred_at),
                            );
                            let _ = events.send(event);
                            if event.status == crate::NodeStatus::Down
                                && self.membership.get_node(&event.node_id).is_none()
                            {
                                self.leases.remove(event.node_id);
                            }
                        }
                        Ok(None)
                    }
                    Err(()) if respond && matches!(command, LeaseCommand::Heartbeat { .. }) => {
                        // A stale proposal may commit in another term, but it
                        // did not renew the lease and cannot authorize serving.
                        Err("lease heartbeat was superseded".into())
                    }
                    _ => Ok(None),
                }
            }
            EntryPayload::Normal(Command::Desired(desired)) => {
                if desired.generation > self.desired.generation {
                    self.desired = desired;
                    self.publish_membership(status)?;
                }
                Ok(None)
            }
        };
        self.last_applied = Some(log_id);
        Ok(reply)
    }
}

impl<S: StateMachine> RaftStateMachine<Types> for Store<S> {
    type SnapshotData = SnapshotData;
    type SnapshotBuilder = SnapshotBuilder<S>;

    async fn applied_state(&mut self) -> io::Result<(Option<LogId>, StoredMembership)> {
        let state = self.state.read().unwrap();
        Ok((state.last_applied, state.membership.clone()))
    }

    async fn apply<St>(&mut self, mut entries: St) -> io::Result<()>
    where
        St: Stream<Item = io::Result<EntryResponder<Types>>> + Unpin + Send,
    {
        while let Some((entry, responder)) = entries.try_next().await? {
            let mut state = self.state.write().unwrap();
            if state.sealed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let reply =
                state.apply_entry(&self.status, &self.events, entry, responder.is_some())?;
            if let Some(responder) = responder {
                // A response serialization error must not stop Raft after the
                // application command has already taken effect.
                responder.send(reply);
            }
        }
        Ok(())
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta,
        data: SnapshotData,
    ) -> io::Result<()> {
        let mut current = self.snapshot.clone().lock_owned().await;
        let meta = meta.clone();
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let app = data.application()?;
            {
                let mut state = store.state.write().unwrap();
                if state.sealed {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                let control = decode_membership::<S>(&data)?;
                state.restore(&meta, control, data.app_version, &app)?;
            }
            drop(app);
            let _disk = store.lock_disk()?;
            let snapshot = data.publish(&store.dir, SNAPSHOT_FILE)?;
            store
                .state
                .read()
                .unwrap()
                .publish_membership(&store.status)?;
            let disk_size = snapshot.disk_size();
            let logical_size = snapshot.size();
            *current = Some(Snapshot { meta, snapshot });
            store.record_snapshot_size(disk_size, logical_size);
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn get_current_snapshot(&mut self) -> io::Result<Option<Snapshot>> {
        Ok(self.snapshot.lock().await.clone())
    }

    async fn try_create_snapshot_builder(&mut self, force: bool) -> Option<Self::SnapshotBuilder> {
        Some(SnapshotBuilder {
            store: self.clone(),
            retry: !force,
        })
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        SnapshotBuilder {
            store: self.clone(),
            retry: false,
        }
    }
}

pub(crate) struct SnapshotBuilder<S> {
    store: Store<S>,
    retry: bool,
}

impl<S: StateMachine> RaftSnapshotBuilder<Types> for SnapshotBuilder<S> {
    type SnapshotData = SnapshotData;

    async fn build_snapshot(&mut self) -> io::Result<Snapshot> {
        if !self.retry {
            return self.store.build_snapshot().await;
        }
        retry_snapshot(self.store.snapshot_retry.subscribe(), || {
            self.store.build_snapshot()
        })
        .await
    }
}

async fn retry_snapshot<F: Future<Output = io::Result<Snapshot>> + Send>(
    mut storage_poll: watch::Receiver<bool>,
    mut build: impl FnMut() -> F,
) -> io::Result<Snapshot> {
    let mut warned = false;
    loop {
        if *storage_poll.borrow() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match build().await {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                if !warned {
                    warned = true;
                    tracing::warn!(%error, "Insufficient space for Raft snapshot; will retry compaction");
                }
            }
            result => return result,
        }
        // Keep OpenRaft's one-build slot, but no snapshot or state lock.
        // Wait for storage maintenance to run before another disk attempt.
        let retry_at = Instant::now() + SNAPSHOT_RETRY_INTERVAL;
        drop(
            storage_poll
                .wait_for(|&stopping| stopping || Instant::now() >= retry_at)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?,
        );
    }
}

impl<S: StateMachine> Store<S> {
    async fn build_snapshot(&self) -> io::Result<Snapshot> {
        // A spawned blocking job can outlive its caller. Keep the publication
        // lock through both the rename and the matching cache update.
        let mut current = self.snapshot.clone().lock_owned().await;
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let (meta, leases, app_bytes, dirty_at, encoded, state_version) = {
                let state = store.state.read().unwrap();
                let meta = SnapshotMeta {
                    last_log_id: state.last_applied,
                    last_membership: state.membership.clone(),
                };
                if let Some(current) = current
                    .as_ref()
                    .filter(|current| current.meta.last_log_id == meta.last_log_id)
                {
                    return Ok(current.clone());
                }
                (
                    meta,
                    Bytes::from(encode(&MembershipState {
                        leases: &state.leases,
                        desired: &state.desired,
                        retired: &state.retired,
                    })?),
                    state.app_bytes_since_snapshot,
                    state.app_dirty_at,
                    (state.app_dirty_at.is_some() || current.is_none())
                        .then(|| state.app.snapshot_versioned(state.state_version)),
                    state.state_version,
                )
            };
            // Release the state read lock before writing or syncing the file.
            let _disk = store.lock_disk()?;
            let snapshot = SnapshotData::build(
                &store.dir,
                SNAPSHOT_FILE,
                &meta,
                leases,
                match &encoded {
                    Some(data) => SnapshotBody::Encoded(data),
                    None => SnapshotBody::Previous(&current.as_ref().unwrap().snapshot),
                },
                state_version,
                store.storage_key.clone(),
            )?;
            let snapshot = Snapshot { meta, snapshot };
            // Subtract only the bytes captured under the read lock. Applying
            // can proceed during disk writes, but installs and other builds
            // can't move the baseline until we release the publication lock.
            let mut state = store.state.write().unwrap();
            state.app_bytes_since_snapshot -= app_bytes;
            if state.app_dirty_at == dirty_at {
                state.app_dirty_at = None;
            }
            drop(state);
            *current = Some(snapshot.clone());
            store.record_snapshot_size(snapshot.snapshot.disk_size(), snapshot.snapshot.size());
            Ok(snapshot)
        })
        .await
        .map_err(io::Error::other)?
    }
}

fn snapshot_backlog_budget(snapshot_size: u64) -> u64 {
    snapshot_size.clamp(MIN_SNAPSHOT_BACKLOG, MAX_SNAPSHOT_BACKLOG)
}

impl<S> Store<S> {
    pub(crate) fn with_snapshot_limit(mut self, limit: u64) -> Self {
        self.snapshot_limit = limit;
        self
    }

    pub(crate) fn snapshot_size(&self) -> u64 {
        self.snapshot_size.load(Ordering::Relaxed)
    }

    fn record_snapshot_size(&self, disk_size: u64, size: u64) {
        self.snapshot_size.store(disk_size, Ordering::Relaxed);
        if size > self.snapshot_limit {
            tracing::warn!(
                snapshot_size_bytes = size,
                limit_bytes = self.snapshot_limit,
                "new Raft snapshot exceeds the configured transfer limit"
            );
        }
    }

    fn lock_disk(&self) -> io::Result<std::sync::MutexGuard<'_, bool>> {
        // OpenRaft snapshot jobs can outlive RaftCore. Shutdown fences the disk
        // before releasing the WAL directory lock to a successor process.
        let open = self.disk_open.lock().unwrap();
        if !*open {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(open)
    }
}

pub(crate) fn private_tempfile(dir: &Path) -> io::Result<tempfile::NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder
        .prefix(TEMP_FILE_PREFIX)
        .rand_bytes(TEMP_FILE_RANDOM_LEN);
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o600));
    builder.tempfile_in(dir)
}

pub(crate) fn is_staged_tempfile(name: &OsStr) -> bool {
    let name = name.as_encoded_bytes();
    name.strip_prefix(TEMP_FILE_PREFIX.as_bytes())
        .is_some_and(|suffix| {
            suffix.len() == TEMP_FILE_RANDOM_LEN && suffix.iter().all(u8::is_ascii_alphanumeric)
        })
}

pub(crate) fn remove_staged_tempfiles(dir: &Path) -> io::Result<()> {
    let mut removed = false;
    for entry in dir.read_dir()? {
        let entry = entry?;
        if is_staged_tempfile(&entry.file_name()) && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

pub(crate) fn open_private_file(path: &Path) -> io::Result<File> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "cluster state path is not a regular file: {}",
                path.display()
            ),
        ));
    }
    let file = File::open(path)?;
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

pub(crate) fn atomic_write(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut temp = private_tempfile(dir)?;
    write(temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    temp.persist(dir.join(name))?;
    File::open(dir)?.sync_all()
}

pub(crate) fn prepare_dir(dir: &Path, wal: bool) -> io::Result<()> {
    create_durable_dir(dir)?;
    let metadata = fs::symlink_metadata(dir)?;
    if !metadata.is_dir() {
        // A path error says nothing about the Raft contents. Do not archive a WAL symlink.
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cluster data and WAL paths must be real directories",
        ));
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        if wal {
            tracing::warn!(path = %dir.display(), "restricting existing cluster WAL directory to mode 0700");
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            File::open(dir)?.sync_all()?;
        } else {
            tracing::warn!(path = %dir.display(), "INSECURE cluster data directory is group/world accessible; restrict it to mode 0700");
        }
    }
    #[cfg(not(unix))]
    let _ = wal;
    Ok(())
}

fn create_durable_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() || dir.as_os_str().is_empty() {
        return Ok(());
    }
    let parent = dir.parent().ok_or(io::ErrorKind::NotFound)?;
    create_durable_dir(parent)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    match builder.create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {}
        Err(error) => return Err(error),
    }
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    File::open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[tokio::test]
    async fn applied_advertisements_choose_the_first_version_then_raise_monotonically() {
        struct App;
        impl StateMachine for App {
            type Command = ();
            type Response = ();
            const WRITE_VERSION: u16 = 3;
            fn apply(&mut self, _: u64, _: ()) {}
            fn snapshot(&self) -> Vec<u8> {
                Vec::new()
            }
            fn restore(&mut self, _: &[u8]) -> Result<(), crate::ClusterError> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(App, dir.path().into(), None).unwrap();
        let leader = Leadership {
            term: 1,
            node_id: 1,
        };
        let members = |ids: &[u64]| {
            EntryPayload::Membership(MembershipOf::<Types>::from(
                ids.iter()
                    .map(|&id| {
                        (
                            id,
                            BasicNode {
                                addr: format!("127.0.0.1:{id}"),
                            },
                        )
                    })
                    .collect::<BTreeMap<_, _>>(),
            ))
        };
        let stamp = |millis| Stamp {
            leader,
            millis,
            occurred_at: Duration::ZERO,
        };
        let advertise = |node_id, index, newest| {
            EntryPayload::Normal(Command::Lease(LeaseCommand::Heartbeat {
                node_id,
                stamp: stamp(index),
                versions: (1, newest),
            }))
        };
        let expire = |node_id, index, heartbeat_index| {
            EntryPayload::Normal(Command::Lease(LeaseCommand::Expire {
                node_id,
                heartbeat_index: Some(heartbeat_index),
                stamp: stamp(index),
                timeout_ms: 1,
            }))
        };
        for (index, (payload, expected)) in [
            (members(&[1, 2, 3]), 0),
            (advertise(1, 1, 2), 2), // first valid advertisement sets the active version
            (advertise(2, 2, 1), 2), // incompatible; not recorded
            (advertise(2, 3, 3), 2),
            (advertise(3, 4, 3), 2),
            (expire(3, 5, 4), 2), // even an advertised v3 member blocks while down
            (advertise(1, 6, 3), 2),
            (members(&[1, 2]), 3),
            (advertise(2, 8, 2), 3), // rolling back below active cannot renew
        ]
        .into_iter()
        .enumerate()
        {
            let id = LogId::new(leader, index as u64);
            store
                .replay_for_fork(vec![EntryOf::<Types> {
                    log_id: id,
                    payload,
                }])
                .unwrap();
            let status = store.status.borrow();
            assert_eq!(status.state_version, expected);
            if index == 2 {
                assert_eq!(status.members[&2].state_versions, None);
                assert_eq!(status.members[&2].liveness, crate::NodeStatus::Unknown);
            }
            if index == 8 {
                assert_eq!(status.members[&2].state_versions, Some((1, 3)));
            }
            assert_eq!(store.last_applied(), Some(id));
        }
        let saved = store.build_snapshot().await.unwrap();
        assert_eq!(saved.snapshot.app_version, 3);
        let restored = Store::open(App, dir.path().into(), None).unwrap();
        assert_eq!(*store.status.borrow(), *restored.status.borrow());
    }

    #[test]
    fn snapshot_backlog_budget_scales_between_bounded_limits() {
        assert_eq!(snapshot_backlog_budget(0), MIN_SNAPSHOT_BACKLOG);
        assert_eq!(
            snapshot_backlog_budget(MIN_SNAPSHOT_BACKLOG - 1),
            MIN_SNAPSHOT_BACKLOG
        );
        assert_eq!(
            snapshot_backlog_budget(MIN_SNAPSHOT_BACKLOG + 1),
            MIN_SNAPSHOT_BACKLOG + 1
        );
        assert_eq!(
            snapshot_backlog_budget(MAX_SNAPSHOT_BACKLOG - 1),
            MAX_SNAPSHOT_BACKLOG - 1
        );
        assert_eq!(snapshot_backlog_budget(u64::MAX), MAX_SNAPSHOT_BACKLOG);
    }

    #[test]
    fn staging_cleanup_removes_only_exact_regular_tempfiles() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (_, staged) = private_tempfile(dir).unwrap().keep().unwrap();

        let unrelated = [
            ".mqx-Ab12X",
            ".mqx-Ab12Xy",
            ".mqx-Ab12XyZ",
            ".mqx-Ab12-y",
            ".mqx-stage-Ab12Xy~",
            crate::survivor::LOCK_FILE,
            crate::survivor::IDENTITY_FILE,
            crate::survivor::RECORD_FILE,
            SNAPSHOT_FILE,
            RETIRED_FILE,
        ];
        for name in unrelated {
            fs::write(dir.join(name), name.as_bytes()).unwrap();
        }
        let subdirs = [".mqx-D1rABC", "wal", crate::survivor::DISCARDED];
        for name in subdirs {
            let nested = dir.join(name);
            fs::create_dir(&nested).unwrap();
            fs::write(nested.join(".mqx-A1b2C3"), b"nested state").unwrap();
        }
        #[cfg(unix)]
        let symlink = {
            let link = dir.join(".mqx-stage-SymlnK");
            std::os::unix::fs::symlink(dir.join(SNAPSHOT_FILE), &link).unwrap();
            link
        };

        remove_staged_tempfiles(dir).unwrap();
        assert!(!staged.exists());
        for name in unrelated {
            assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes());
        }
        for name in subdirs {
            assert_eq!(
                fs::read(dir.join(name).join(".mqx-A1b2C3")).unwrap(),
                b"nested state"
            );
        }
        #[cfg(unix)]
        assert!(symlink.is_symlink());
    }

    #[tokio::test(start_paused = true)]
    async fn disk_full_snapshot_resumes_after_storage_maintenance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let (storage, polls) = watch::channel(false);
        let mut first = true;
        let mut result = std::pin::pin!(retry_snapshot(polls, || {
            let full = std::mem::take(&mut first);
            async move {
                if full {
                    return Err(io::ErrorKind::StorageFull.into());
                }
                let meta = SnapshotMeta::default();
                let snapshot = SnapshotData::build(
                    path,
                    SNAPSHOT_FILE,
                    &meta,
                    Bytes::new(),
                    SnapshotBody::Encoded(b"compacted"),
                    1,
                    None,
                )?;
                Ok(Snapshot { meta, snapshot })
            }
        }));
        assert!(futures_util::poll!(&mut result).is_pending());
        assert!(!path.join(SNAPSHOT_FILE).exists());
        tokio::time::advance(SNAPSHOT_RETRY_INTERVAL).await;
        assert!(futures_util::poll!(&mut result).is_pending());
        storage.send_replace(false);
        assert_eq!(
            result.await.unwrap().snapshot.application().unwrap(),
            b"compacted"
        );
        let fatal = retry_snapshot(storage.subscribe(), || {
            std::future::ready(Err(io::ErrorKind::InvalidData.into()))
        })
        .await;
        assert_eq!(fatal.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn control_compaction_preserves_application_hooks_and_previous_images() {
        #[derive(Default)]
        struct Counts(u8);
        impl StateMachine for Counts {
            type Command = u8;
            type Response = ();
            fn apply(&mut self, _: u64, delta: u8) {
                self.0 += delta;
            }
            fn on_node_event(&mut self, _: NodeEvent) {
                self.0 += 1;
            }
            fn on_members_removed(&mut self, _: u64, _: &BTreeSet<u64>) {
                self.0 += 2;
            }
            fn snapshot(&self) -> Vec<u8> {
                vec![self.0]
            }
            fn restore(&mut self, bytes: &[u8]) -> Result<(), crate::ClusterError> {
                self.0 = bytes[0];
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(Counts::default(), dir.path().into(), None).unwrap();
        let initial = store.build_snapshot().await.unwrap();
        let leader = Leadership {
            term: 1,
            node_id: 1,
        };
        let membership = |ids: &[u64]| {
            EntryPayload::Membership(MembershipOf::<Types>::from(
                ids.iter()
                    .map(|&id| {
                        (
                            id,
                            BasicNode {
                                addr: format!("127.0.0.1:{id}"),
                            },
                        )
                    })
                    .collect::<BTreeMap<_, _>>(),
            ))
        };
        let heartbeat = |node_id, millis| {
            EntryPayload::Normal(Command::Lease(LeaseCommand::Heartbeat {
                node_id,
                stamp: Stamp {
                    leader,
                    millis,
                    occurred_at: Duration::from_millis(millis),
                },
                versions: (1, 1),
            }))
        };
        let app = EntryPayload::Normal(Command::App(version::encode(&8u8, 1).unwrap()));
        for (index, (payload, expected)) in [
            (membership(&[1, 2]), 0), // only the snapshot header changes
            (heartbeat(1, 1), 1),     // node became alive
            (heartbeat(1, 2), 1),     // no liveness transition
            (heartbeat(2, 3), 2),
            (membership(&[1]), 4), // member removal reached the application
            (
                EntryPayload::Normal(Command::Lease(LeaseCommand::Expire {
                    node_id: 2,
                    heartbeat_index: Some(3),
                    stamp: Stamp {
                        leader,
                        millis: 10,
                        occurred_at: Duration::from_millis(10),
                    },
                    timeout_ms: 5,
                })),
                5, // retirement still delivers Down once, before deleting the lease
            ),
            (app, 13),
            (EntryPayload::Blank, 13),
        ]
        .into_iter()
        .enumerate()
        {
            let id = LogId::new(leader, index as u64);
            store
                .replay_for_fork(vec![EntryOf::<Types> {
                    log_id: id,
                    payload,
                }])
                .unwrap();
            let snapshot = store.build_snapshot().await.unwrap();
            assert_eq!(snapshot.meta.last_log_id, Some(id));
            assert_eq!(snapshot.snapshot.application().unwrap(), [expected]);
        }
        let stale = store
            .state
            .write()
            .unwrap()
            .apply_entry(
                &store.status,
                &store.events,
                EntryOf::<Types> {
                    log_id: LogId::new(
                        Leadership {
                            term: 2,
                            node_id: 1,
                        },
                        8,
                    ),
                    payload: heartbeat(1, 3),
                },
                true,
            )
            .unwrap();
        assert!(
            stale.is_err(),
            "a heartbeat stamped in the old term cannot renew"
        );
        assert_eq!(initial.snapshot.application().unwrap(), [0]);
        let restarted = Store::open(Counts::default(), dir.path().into(), None).unwrap();
        assert_eq!(restarted.state.read().unwrap().app.0, 13);
        assert_eq!(restarted.status.borrow().retired, BTreeSet::from([2]));
        assert_eq!(
            restarted.state.read().unwrap().leases.statuses(),
            BTreeMap::from([(1, crate::NodeStatus::Alive)])
        );
    }

    struct PausedEncoder {
        entered: Arc<tokio::sync::Notify>,
        release: SyncMutex<mpsc::Receiver<()>>,
    }

    impl StateMachine for PausedEncoder {
        type Command = ();
        type Response = ();
        fn apply(&mut self, _: u64, _: ()) {}
        fn snapshot(&self) -> Vec<u8> {
            self.entered.notify_one();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            vec![42]
        }
        fn restore(&mut self, _: &[u8]) -> Result<(), crate::ClusterError> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_snapshot_builder_publishes_matching_disk_and_cache() {
        let dir = tempfile::tempdir().unwrap();
        let (release, wait) = mpsc::channel();
        let entered = Arc::new(tokio::sync::Notify::new());
        let mut store = Store::open(
            PausedEncoder {
                entered: entered.clone(),
                release: SyncMutex::new(wait),
            },
            dir.path().into(),
            None,
        )
        .unwrap();
        assert_eq!(store.snapshot_size(), 0);
        let body = version::encode(&(), 1).unwrap();
        let log_id = |index| {
            LogId::new(
                Leadership {
                    term: 1,
                    node_id: 1,
                },
                index,
            )
        };
        let entry = |index| EntryOf::<Types> {
            log_id: log_id(index),
            payload: EntryPayload::Normal(Command::App(body.clone())),
        };
        store.replay_for_fork(vec![entry(0)]).unwrap();

        // Hold the disk fence so another entry can apply after capture but
        // before the detached builder publishes its snapshot.
        let (release_disk, wait_disk) = mpsc::channel();
        let disk_locked = Arc::new(tokio::sync::Notify::new());
        let disk_job = tokio::task::spawn_blocking({
            let store = store.clone();
            let disk_locked = disk_locked.clone();
            move || {
                let _disk = store.lock_disk().unwrap();
                disk_locked.notify_one();
                wait_disk.recv_timeout(Duration::from_secs(5)).unwrap();
            }
        });
        disk_locked.notified().await;

        let builder = store.clone();
        let job = tokio::spawn(async move { builder.build_snapshot().await });
        // This task must still run on a single worker while encoding is paused.
        entered.notified().await;
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        let tail = entry(1);
        let control = EntryOf::<Types> {
            log_id: log_id(2),
            payload: EntryPayload::Blank,
        };
        tokio::task::spawn_blocking({
            let store = store.clone();
            move || store.replay_for_fork(vec![tail, control]).unwrap()
        })
        .await
        .unwrap();
        release_disk.send(()).unwrap();
        disk_job.await.unwrap();

        let cached = store.get_current_snapshot().await.unwrap().unwrap();
        let (meta, disk) =
            SnapshotData::open(File::open(dir.path().join(SNAPSHOT_FILE)).unwrap(), None).unwrap();
        assert_eq!(cached.meta, meta);
        assert_eq!(meta.last_log_id, Some(log_id(0)));
        let state = store.state.read().unwrap();
        assert_eq!(state.last_applied, Some(log_id(2)));
        assert_eq!(state.app_bytes_since_snapshot, body.len() as u64);
        assert_eq!(store.snapshot_size(), disk.size());
        assert_eq!(cached.snapshot.application().unwrap(), [42]);
        assert_eq!(disk.application().unwrap(), [42]);
    }
}
