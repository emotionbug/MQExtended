//! A single database orders committed broker commands. Every broker tails the
//! same journal. Notifications only reduce latency, never determine correctness.
mod auth;
mod driver;
mod schema;
mod settings;
use super::*;
use crate::sys::NodeSample;
pub use auth::Authentication;
use driver::{
    Driver,
    Param::{Data, Int, Token},
};
pub use settings::{Engine, SchemaMode, SharedDatabaseConfig};
use std::io;
use tokio::time::{interval, timeout, timeout_at};
const HEARTBEAT: Duration = Duration::from_secs(1);
// Stop locally before PostgreSQL can replace the owner (six seconds).
const LOCAL_LEASE: Duration = Duration::from_secs(4);
pub(super) const TIMEOUT: Duration = Duration::from_secs(5);
const SNAPSHOT_ENTRIES: i64 = 8192;
const SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("PostgreSQL: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    #[error("MySQL/MariaDB: {0}")]
    Mysql(#[from] mysql_async::Error),
    #[error("Oracle: {0}")]
    Oracle(#[from] oracle::Error),
    #[error("SQL schema: {0}")]
    Schema(String),
    #[error("database task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("missing or invalid database row")]
    BadRow,
    #[error(transparent)]
    Broker(#[from] ClusterError),
    #[error("cannot encode database record: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("invalid database record: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
    #[error("shared database lease lost")]
    Fenced,
    #[error("gap in shared database journal after position {0}")]
    Gap(i64),
}

type ResultDb<T> = Result<T, Error>;

#[derive(Serialize, Deserialize)]
enum Entry {
    Command(Box<Command>),
    Lost { node: u64, now: Duration },
}

enum Request {
    Append(Box<Command>, bool, oneshot::Sender<Option<Applied>>),
    Refresh(oneshot::Sender<()>),
    Visible(i64, oneshot::Sender<bool>),
    Stop(oneshot::Sender<()>),
}

#[derive(Default)]
struct Members {
    coordinator: Option<u64>,
    nodes: BTreeMap<u64, Option<NodeSample>>,
    sample: Option<NodeSample>,
}

struct View {
    machine: RwLock<Machine>,
    members: RwLock<Members>,
}

pub(super) struct Database {
    view: Arc<View>,
    sender: mpsc::Sender<Request>,
    lease: watch::Receiver<Option<Instant>>,
}

impl SharedDatabaseConfig {
    /// Check the deployment without installing anything, even in automatic mode.
    /// No broker is registered and no session or journal data is written.
    pub async fn check_schema(mut self) -> Result<usize, ClusterError> {
        self.schema_mode = SchemaMode::Manual;
        let version = self.engine.schema_migrations().len();
        self.open().await?;
        Ok(version)
    }

    async fn open(self) -> Result<(Driver, driver::Wake), ClusterError> {
        let engine = self.engine;
        let mode = self.schema_mode;
        let (config, settings) =
            tokio::task::spawn_blocking(move || self.settings().map(|s| (self, s)))
                .await
                .map_err(io::Error::other)??;
        let (mut client, wake) =
            timeout(Duration::from_secs(20), Driver::connect(config, settings))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "database connection or AWS credentials timeout",
                    )
                })?
                .map_err(io::Error::other)?;
        timeout(TIMEOUT, client.ensure_schema(engine, mode))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "database schema check timed out")
            })?
            .map_err(io::Error::other)?;
        Ok((client, wake))
    }
}
impl Database {
    pub(super) async fn start(
        config: SharedDatabaseConfig,
        machine: Machine,
    ) -> Result<Self, ClusterError> {
        let (client, mut wake) = config.open().await?;
        let owner = machine.owner;
        let view = Arc::new(View {
            machine: RwLock::new(machine),
            members: RwLock::default(),
        });
        let (renew, lease) = watch::channel(None);
        let (sender, mut rx) = mpsc::channel(128);
        let mut worker = Worker {
            client,
            id: owner.node as i64,
            token: owner.incarnation,
            view: view.clone(),
            applied: 0,
            snapshot_at: 0,
            bytes: 0,
            renew,
        };
        match timeout(TIMEOUT, worker.initialize()).await {
            Ok(Ok(())) => (),
            Ok(Err(Error::Broker(error))) => return Err(error),
            Ok(Err(error)) => return Err(io::Error::other(error).into()),
            Err(_) => {
                return Err(
                    io::Error::new(io::ErrorKind::TimedOut, "database startup timeout").into(),
                );
            }
        }
        tokio::spawn(async move {
            let mut beat = interval(HEARTBEAT);
            beat.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                let deadline = worker.renew.borrow().expect("registered database lease");
                let step = async {
                    tokio::select! {
                        biased;
                        _ = beat.tick() => worker.heartbeat().await.map(|()| true),
                        request = rx.recv() => worker.handle(request).await,
                        result = wake.next() => { result?; worker.refresh().await.map(|()| true) },
                    }
                };
                match timeout_at(deadline, step).await {
                    Ok(Ok(true)) => continue,
                    Ok(Ok(false)) => break,
                    Ok(Err(error)) => tracing::error!(%error, "shared database stopped"),
                    Err(_) => tracing::error!("shared database lease renewal timed out"),
                }
                break;
            }
            worker.renew.send_replace(None);
        });
        Ok(Self {
            view,
            sender,
            lease,
        })
    }

    pub(super) fn read<R>(&self, f: impl FnOnce(&Machine) -> R) -> R {
        f(&self.view.machine.read().unwrap())
    }

    pub(super) fn serving(&self) -> bool {
        self.lease.borrow().is_some_and(|at| Instant::now() < at) && !self.sender.is_closed()
    }

    pub(super) async fn stopped(&self) {
        let mut lease = self.lease.clone();
        loop {
            let Some(deadline) = *lease.borrow_and_update() else {
                return;
            };
            if !matches!(timeout_at(deadline, lease.changed()).await, Ok(Ok(()))) {
                return;
            }
        }
    }

    pub(super) fn coordinator(&self) -> Option<u64> {
        self.view
            .members
            .read()
            .unwrap()
            .coordinator
            .filter(|_| self.serving())
    }

    pub(super) fn alive(&self, node: u64) -> bool {
        self.view.members.read().unwrap().nodes.contains_key(&node)
    }

    pub(super) fn sample(&self, sample: NodeSample) {
        self.view.members.write().unwrap().sample = Some(sample);
    }

    pub(super) fn samples(&self) -> BTreeMap<u64, NodeSample> {
        self.view
            .members
            .read()
            .unwrap()
            .nodes
            .iter()
            .filter_map(|(&id, sample)| sample.map(|s| (id, s)))
            .collect()
    }

    async fn request<T>(
        &self,
        request: impl FnOnce(oneshot::Sender<T>) -> Request,
    ) -> Result<T, ClusterError> {
        if !self.serving() {
            return Err(ClusterError::Shutdown);
        }
        let (tx, rx) = oneshot::channel();
        let request = request(tx);
        let uncertain = || ClusterError::WriteUncertain("database response lost".into());
        timeout(TIMEOUT, async {
            self.sender
                .send(request)
                .await
                .map_err(|_| ClusterError::Shutdown)?;
            rx.await.map_err(|_| uncertain())
        })
        .await
        .map_err(|_| uncertain())?
    }

    pub(super) async fn linearizable_read<R>(
        &self,
        read: impl FnOnce(&Machine) -> R,
    ) -> Result<R, ClusterError> {
        self.request(Request::Refresh).await?;
        Ok(self.read(read))
    }
    pub(super) async fn submit(&self, command: Command) -> Result<Applied, ClusterError> {
        let applied = self
            .request(|tx| Request::Append(Box::new(command), false, tx))
            .await?;
        Ok(applied.expect("ordinary writes do not require the coordinator"))
    }
    pub(super) async fn submit_if_coordinator(
        &self,
        command: Command,
    ) -> Result<Option<Applied>, ClusterError> {
        self.request(|tx| Request::Append(Box::new(command), true, tx))
            .await
    }
    pub(super) async fn fence(&self, index: u64) -> Result<(), ClusterError> {
        timeout(TIMEOUT + LOCAL_LEASE, async {
            while !self
                .request(|reply| Request::Visible(index as i64, reply))
                .await?
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok(())
        })
        .await
        .map_err(|_| ClusterError::WriteUncertain("database visibility deadline".into()))?
    }

    pub(super) async fn shutdown(&self) -> Result<(), ClusterError> {
        self.request(Request::Stop).await
    }
}

struct Worker {
    client: Driver,
    id: i64,
    token: [u8; 16],
    view: Arc<View>,
    applied: i64,
    snapshot_at: i64,
    bytes: usize,
    renew: watch::Sender<Option<Instant>>,
}

impl Worker {
    // Lock before checking ownership. Sequence numbers alone can commit in
    // reverse order and let another broker skip a transaction during replay.
    async fn lock(&mut self) -> ResultDb<i64> {
        self.client.begin().await?;
        self.client
            .one("SELECT pos FROM {db}head FOR UPDATE", vec![])
            .await?
            .number(0)
    }
    async fn append(&mut self, pos: i64, entry: &Entry) -> ResultDb<usize> {
        let bytes = rmp_serde::to_vec_named(entry)?;
        let size = bytes.len();
        if let Driver::Postgres(client) = &self.client {
            client
                .execute(
                    "WITH next AS (UPDATE mqextended.head SET pos=pos+1 RETURNING pos)
                INSERT INTO mqextended.journal SELECT pos,$1 FROM next
                RETURNING pg_notify('mqextended_changed',current_setting('mqx.node_id'))",
                    &[&bytes],
                )
                .await?;
        } else {
            self.client
                .exec("UPDATE {db}head SET pos=?", vec![Int(pos)])
                .await?;
            self.client
                .exec(
                    "INSERT INTO {db}journal (pos,data) VALUES (?,?)",
                    vec![Int(pos), Data(Some(bytes))],
                )
                .await?;
        }
        Ok(size)
    }
    // Called under the head lock. No new incarnation can register between
    // removing a lease and committing its ordered will and disconnect effects.
    async fn retire(&mut self, mut pos: i64, leaving: i64, now: Duration) -> ResultDb<()> {
        let expired = self
            .client
            .query(
                "SELECT id FROM {db}nodes WHERE expires<={now} OR id=? ORDER BY id",
                vec![Int(leaving)],
            )
            .await?;
        for row in expired {
            let id = row.number(0)?;
            self.client
                .exec("DELETE FROM {db}nodes WHERE id=?", vec![Int(id)])
                .await?;
            pos += 1;
            self.append(
                pos,
                &Entry::Lost {
                    node: id as u64,
                    now,
                },
            )
            .await?;
        }
        Ok(())
    }
    async fn initialize(&mut self) -> ResultDb<()> {
        self.client.begin().await?;
        let config = self.view.machine.read().unwrap().config.startup().clone();
        let limits = config.reloadable_limits();
        let settings = rmp_serde::to_vec(&(
            config.max_inflight_messages,
            config.max_inflight_bytes,
            config.max_queued_messages,
            config.max_queued_bytes,
            config.max_packet_size,
            config.retain_expiry_interval,
            config.retain_available,
            config.check_retain_source,
            config.global_max_clients,
            config.sparkplug_aware,
            &config.iot,
        ))?;
        let seed = match self.client {
            Driver::Postgres(_) => {
                "INSERT INTO {db}head (version,settings) VALUES (CAST(? AS BIGINT),?) ON CONFLICT DO NOTHING"
            }
            Driver::Mysql(_) => {
                "INSERT INTO {db}head (singleton,version,settings) VALUES (1,?,?) ON DUPLICATE KEY UPDATE singleton=1"
            }
            Driver::Oracle(_) => "INSERT INTO {db}head (singleton,version,settings) VALUES (1,?,?)",
        };
        match self
            .client
            .exec(
                seed,
                vec![Int(i64::from(STATE_VERSION)), Data(Some(settings.clone()))],
            )
            .await
        {
            Err(Error::Oracle(err)) if err.oci_code() == Some(1) => (),
            result => {
                result?;
            }
        }
        let stmt = if matches!(self.client, Driver::Postgres(_)) {
            "SELECT version::bigint,settings,snapshot_pos,snapshot,pos FROM {db}head FOR UPDATE"
        } else {
            "SELECT version,settings,snapshot_pos,snapshot,pos FROM {db}head FOR UPDATE"
        };
        let mut head = self.client.one(stmt, vec![]).await?;
        if head.number(0)? != i64::from(STATE_VERSION)
            || head.bytes(1)?.as_deref() != Some(&settings)
        {
            return Err(ClusterError::InvalidConfig(
                "shared database state version or broker settings differ".into(),
            )
            .into());
        }
        self.applied = head.number(2)?;
        self.snapshot_at = self.applied;
        let snapshot = head.bytes(3)?;
        let mut pos = head.number(4)?;
        drop(head);
        if pos == 0 {
            pos += 1;
            self.append(
                pos,
                &Entry::Command(Box::new(Command::ReloadLimits(limits))),
            )
            .await?;
        }
        self.retire(pos, 0, wall_now()).await?;
        if self
            .client
            .one(
                "SELECT COUNT(*) FROM {db}nodes WHERE id=?",
                vec![Int(self.id)],
            )
            .await?
            .number(0)?
            != 0
        {
            return Err(ClusterError::InvalidConfig(
                "shared_database.node_id already in use".into(),
            )
            .into());
        }
        let deadline = Instant::now() + LOCAL_LEASE;
        self.client
            .exec(
                "INSERT INTO {db}nodes (id,token,applied,expires) VALUES (?,?,?,{expires})",
                vec![Int(self.id), Token(self.token), Int(self.applied)],
            )
            .await?;
        self.client.finish(true).await?;
        if let Some(snapshot) = snapshot {
            self.view.machine.write().unwrap().restore(&snapshot)?;
        }
        self.refresh().await?;
        self.members().await?;
        if Instant::now() >= deadline {
            return Err(Error::Fenced);
        }
        self.renew.send_replace(Some(deadline));
        Ok(())
    }
    async fn members(&mut self) -> ResultDb<()> {
        let rows = self
            .client
            .query(
                "SELECT id,{sample} FROM {db}nodes WHERE expires>{now}",
                vec![],
            )
            .await?;
        let mut nodes = BTreeMap::new();
        for mut row in rows {
            nodes.insert(
                row.number(0)? as u64,
                row.bytes(1)?
                    .as_deref()
                    .map(rmp_serde::from_slice)
                    .transpose()?,
            );
        }
        let mut members = self.view.members.write().unwrap();
        members.coordinator = nodes.keys().next().copied();
        members.nodes = nodes;
        Ok(())
    }
    async fn check_owner(&mut self, coordinator: bool) -> ResultDb<bool> {
        let rows = self
            .client
            .query(
                "SELECT id FROM {db}nodes WHERE id=? AND token=? AND expires>{now}",
                vec![Int(self.id), Token(self.token)],
            )
            .await?;
        if rows.is_empty() {
            return Err(Error::Fenced);
        }
        if !coordinator {
            return Ok(true);
        }
        Ok(self
            .client
            .one(
                "SELECT COUNT(*) FROM {db}nodes WHERE id<? AND expires>{now}",
                vec![Int(self.id)],
            )
            .await?
            .number(0)?
            == 0)
    }
    async fn handle(&mut self, request: Option<Request>) -> ResultDb<bool> {
        match request {
            Some(Request::Append(command, coordinator, reply)) => {
                if reply.is_closed() {
                    return Ok(true);
                }
                let entry = Entry::Command(command);
                let pos = self.lock().await?;
                if !self.check_owner(coordinator).await? {
                    self.client.finish(false).await?;
                    let _ = reply.send(None);
                    return Ok(true);
                }
                let size = self.append(pos + 1, &entry).await?;
                self.client.finish(true).await?;
                self.catch_up(pos).await?;
                let result = self.apply(pos + 1, entry, size)?;
                let _ = reply.send(result);
            }
            Some(Request::Refresh(reply)) => {
                self.refresh().await?;
                let _ = reply.send(());
            }
            Some(Request::Visible(index, reply)) => {
                let waiting=self.client.one("SELECT COUNT(*) FROM {db}nodes WHERE id<>? AND applied<? AND expires>{now}",vec![Int(self.id),Int(index)]).await?.number(0)?;
                let _ = reply.send(waiting == 0);
            }
            stop @ (Some(Request::Stop(_)) | None) => {
                let now = self.now();
                let pos = self.lock().await?;
                self.check_owner(false).await?;
                self.retire(pos, self.id, now).await?;
                let last = self
                    .client
                    .one("SELECT COUNT(*) FROM {db}nodes", vec![])
                    .await?
                    .number(0)?
                    == 0;
                self.client.finish(true).await?;
                if last {
                    self.checkpoint().await?;
                }
                if let Some(Request::Stop(tx)) = stop {
                    let _ = tx.send(());
                }
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn now(&self) -> Duration {
        self.view
            .machine
            .read()
            .unwrap()
            .clock_now()
            .unwrap_or_else(wall_now)
    }

    async fn refresh(&mut self) -> ResultDb<()> {
        let end = self
            .client
            .one("SELECT pos FROM {db}head", vec![])
            .await?
            .number(0)?;
        self.catch_up(end).await
    }
    async fn catch_up(&mut self, end: i64) -> ResultDb<()> {
        if end < self.applied {
            return Err(Error::Gap(self.applied));
        }
        let mut fence = false;
        while self.applied < end {
            let until = end.min(self.applied.saturating_add(64));
            let rows = self
                .client
                .query(
                    "SELECT pos,data FROM {db}journal WHERE pos>? AND pos<=? ORDER BY pos",
                    vec![Int(self.applied), Int(until)],
                )
                .await?;
            for mut row in rows {
                let data = row.bytes(1)?.ok_or(Error::BadRow)?;
                let entry = rmp_serde::from_slice(&data)?;
                fence |= matches!(&entry,Entry::Command(cmd) if ReplicatedLog::needs_fence(cmd));
                let applied = self.apply(row.number(0)?, entry, data.len())?;
                fence |= applied.is_some_and(|result| result.reply.dynamic_security_mutated());
            }
            if self.applied != until {
                return Err(Error::Gap(self.applied));
            }
        }
        // Only visibility fences need an immediate acknowledgement. Ordinary
        // progress is saved by the heartbeat before journal truncation.
        if fence {
            self.client
                .exec(
                    "UPDATE {db}nodes SET applied=? WHERE id=? AND token=?",
                    vec![Int(end), Int(self.id), Token(self.token)],
                )
                .await?;
            self.client.flush_oracle().await?;
        }
        Ok(())
    }
    fn apply(&mut self, index: i64, entry: Entry, size: usize) -> ResultDb<Option<Applied>> {
        if index != self.applied + 1 {
            return Err(Error::Gap(self.applied));
        }
        let mut machine = self.view.machine.write().unwrap();
        let reply = match entry {
            Entry::Command(command) => Some(machine.apply(index as u64, *command)),
            Entry::Lost { node, now } => {
                let effects = machine
                    .state
                    .node_event(index as u64, node, true, Some(now));
                machine
                    .state
                    .remove_retired_storage_pressure(&BTreeSet::from([node]));
                machine.emit(effects, false);
                None
            }
        };
        self.applied = index;
        self.bytes = self.bytes.saturating_add(size);
        Ok(reply)
    }

    async fn heartbeat(&mut self) -> ResultDb<()> {
        let deadline = Instant::now() + LOCAL_LEASE;
        let now = self.now();
        let sample = self
            .view
            .members
            .read()
            .unwrap()
            .sample
            .map(|s| rmp_serde::to_vec(&s))
            .transpose()?;
        let pos = self.lock().await?;
        if self.client.exec("UPDATE {db}nodes SET expires={expires},applied=?,{sample}=? WHERE id=? AND token=? AND expires>{now}",vec![Int(self.applied),Data(sample),Int(self.id),Token(self.token)]).await?==0 {
            return Err(Error::Fenced);
        }
        self.retire(pos, 0, now).await?;
        self.client.finish(true).await?;
        self.renew.send_replace(Some(deadline));
        self.members().await?;
        self.refresh().await?;
        if self.view.members.read().unwrap().coordinator == Some(self.id as u64) {
            self.compact().await?;
        }
        Ok(())
    }

    async fn checkpoint(&mut self) -> ResultDb<()> {
        let snapshot = self.view.machine.read().unwrap().snapshot();
        self.client
            .exec(
                "UPDATE {db}head SET snapshot=?,snapshot_pos=? WHERE snapshot_pos<?",
                vec![Data(Some(snapshot)), Int(self.applied), Int(self.applied)],
            )
            .await?;
        self.client.flush_oracle().await?;
        self.snapshot_at = self.applied;
        self.bytes = 0;
        Ok(())
    }
    async fn compact(&mut self) -> ResultDb<()> {
        if self.applied - self.snapshot_at >= SNAPSHOT_ENTRIES || self.bytes >= SNAPSHOT_BYTES {
            self.checkpoint().await?;
        }
        // Never skip active delivery or takeover effects on a lagging broker.
        self.client.exec("DELETE FROM {db}journal WHERE pos <= (SELECT LEAST(snapshot_pos,(SELECT MIN(applied) FROM {db}nodes)) FROM {db}head)",vec![]).await?;
        self.client.flush_oracle().await?;
        Ok(())
    }
}
