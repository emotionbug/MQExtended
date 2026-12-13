//! A single database orders committed broker commands. Every broker tails the
//! same journal. Notifications only reduce latency, never determine correctness.
mod auth;
mod driver;
mod projection;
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
use tokio::time::{timeout, timeout_at};
const HEARTBEAT: Duration = Duration::from_secs(1);
// Stop locally before PostgreSQL can replace the owner (six seconds).
const LOCAL_LEASE: Duration = Duration::from_secs(4);
pub(super) const TIMEOUT: Duration = Duration::from_secs(5);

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
    #[error("shared database lease renewal timed out")]
    LeaseTimeout,
    #[error("shared database journal deadline exceeded")]
    JournalTimeout,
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
    Coordinator(oneshot::Sender<bool>),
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

    async fn connect(self, journal: bool) -> Result<(Driver, driver::Wake), ClusterError> {
        let (config, settings) =
            tokio::task::spawn_blocking(move || self.settings().map(|s| (self, s)))
                .await
                .map_err(io::Error::other)??;
        timeout(
            Duration::from_secs(20),
            Driver::connect(config, settings, journal),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "database connection or AWS credentials timeout",
            )
        })?
        .map_err(|e| io::Error::other(e).into())
    }

    async fn open(self) -> Result<(Driver, driver::Wake), ClusterError> {
        let engine = self.engine;
        let mode = self.schema_mode;
        let (mut client, wake) = self.connect(true).await?;
        // No lease exists yet. A cold MySQL install can spend several seconds
        // committing individual CREATE TABLEs before the first broker registers.
        let schema_timeout = match mode {
            SchemaMode::Auto => Duration::from_secs(60),
            SchemaMode::Manual => TIMEOUT,
        };
        timeout(schema_timeout, client.ensure_schema(engine, mode))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "database schema setup or validation timed out",
                )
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
        // No lease is registered until all three sessions are ready. Only the
        // journal connection listens for peer writes or installs the schema.
        let ((client, mut wake), heartbeat, projection) = tokio::try_join!(
            config.clone().open(),
            config.clone().connect(false),
            config.connect(false)
        )?;
        let applied = machine.applied.subscribe();
        let owner = machine.owner;
        let view = Arc::new(View {
            machine: RwLock::new(machine),
            members: RwLock::default(),
        });
        let (renew, lease) = watch::channel(None);
        let (sender, rx) = mpsc::channel(128);
        let mut worker = Worker {
            client,
            id: owner.node as i64,
            token: owner.incarnation,
            view: view.clone(),
            applied: 0,
            renew: renew.clone(),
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
        let mut tasks = tokio::task::JoinSet::new();
        let id = worker.id;
        tasks.spawn(renew_lease(
            heartbeat,
            view.clone(),
            id,
            worker.token,
            applied,
            renew.clone(),
        ));
        tasks.spawn(projection::run(projection, view.clone(), id));
        tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                ended = tasks.join_next() => match ended.expect("two maintenance tasks") {
                    Err(e) => Err(Error::Join(e)),
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => Err(Error::Fenced),
                },
                result = worker.run(rx, &mut wake) => result,
            };
            // Never race renewal against retiring this incarnation or have two
            // local writers racing the final journal drain.
            tasks.shutdown().await;
            match result {
                Ok(reply) => {
                    if let Err(error) = worker.stop().await {
                        tracing::error!(%error, "shared database shutdown failed");
                    } else if let Some(tx) = reply {
                        let _ = tx.send(());
                    }
                }
                Err(error) => tracing::error!(%error, "shared database stopped"),
            }
            renew.send_replace(None);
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
    pub(super) async fn confirm_coordinator(&self) -> Result<bool, ClusterError> {
        self.request(Request::Coordinator).await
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

// Isolate renewal from journal locks, replay and projection I/O. A local
// deadline can only move forward after this token's update is committed.
async fn renew_lease(
    (mut client, _guard): (Driver, driver::Wake),
    view: Arc<View>,
    id: i64,
    token: [u8; 16],
    applied: watch::Receiver<u64>,
    renew: watch::Sender<Option<Instant>>,
) -> ResultDb<()> {
    let mut deadline = renew.borrow().expect("registered database lease");
    let mut beat = tokio::time::interval_at(deadline - (LOCAL_LEASE - HEARTBEAT), HEARTBEAT);
    beat.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        beat.tick().await;
        let started = Instant::now();
        if started >= deadline {
            return Err(Error::LeaseTimeout);
        }
        let position = *applied.borrow() as i64;
        let sample = view
            .members
            .read()
            .unwrap()
            .sample
            .map(|s| rmp_serde::to_vec(&s))
            .transpose()?;
        let updated = timeout_at(deadline, async {
            // A visibility fence can already have recorded a newer position.
            let count = client.exec("UPDATE {db}nodes SET expires={expires},applied=GREATEST(applied,?),{sample}=? WHERE id=? AND token=? AND expires>{now}",
                vec![Int(position), Data(sample), Int(id), Token(token)]).await?;
            client.flush_oracle().await?;
            Ok::<_, Error>(count)
        }).await.map_err(|_| Error::LeaseTimeout)??;
        if updated != 1 {
            return Err(Error::Fenced);
        }
        if Instant::now() >= deadline {
            return Err(Error::LeaseTimeout);
        }
        deadline = started + LOCAL_LEASE;
        renew.send_replace(Some(deadline));
    }
}

struct Worker {
    client: Driver,
    id: i64,
    token: [u8; 16],
    view: Arc<View>,
    applied: i64,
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
    async fn append(&mut self, pos: i64, entry: &Entry) -> ResultDb<()> {
        let bytes = rmp_serde::to_vec_named(entry)?;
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
        Ok(())
    }
    // Called under the head lock. No new incarnation can register between
    // removing a lease and committing its ordered will and disconnect effects.
    async fn retire(&mut self, mut pos: i64, leaving: i64, now: Duration) -> ResultDb<i64> {
        let expired = self
            .client
            .query(
                "SELECT id FROM {db}nodes WHERE expires<={now} OR id=? ORDER BY id FOR UPDATE",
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
        Ok(pos)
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
            "SELECT version::bigint,settings,pos FROM {db}head FOR UPDATE"
        } else {
            "SELECT version,settings,pos FROM {db}head FOR UPDATE"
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
        let mut pos = head.number(2)?;
        drop(head);
        self.restore_rows(pos).await?;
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
        self.refresh().await?;
        self.members().await?;
        if Instant::now() >= deadline {
            return Err(Error::Fenced);
        }
        self.renew.send_replace(Some(deadline));
        Ok(())
    }
    // Live IDs are strictly positive. Let the database clock mark expired
    // peers in the same read that determines who should retire them.
    async fn members(&mut self) -> ResultDb<bool> {
        let rows = self
            .client
            .query(
                "SELECT CASE WHEN expires>{now} THEN id ELSE 0 END,{sample}
                 FROM {db}nodes WHERE id<>? OR token=?",
                vec![Int(self.id), Token(self.token)],
            )
            .await?;
        let mut nodes = BTreeMap::new();
        let mut expired = false;
        for mut row in rows {
            let id = row.number(0)?;
            if id == 0 {
                expired = true;
                continue;
            }
            nodes.insert(
                id as u64,
                row.bytes(1)?
                    .as_deref()
                    .map(rmp_serde::from_slice)
                    .transpose()?,
            );
        }
        let local = self.id as u64;
        if !nodes.contains_key(&local) {
            return Err(Error::Fenced);
        }
        let mut members = self.view.members.write().unwrap();
        members.coordinator = nodes.keys().next().copied();
        members.nodes = nodes;
        Ok(expired && members.coordinator == Some(local))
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
    async fn run(
        &mut self,
        mut rx: mpsc::Receiver<Request>,
        wake: &mut driver::Wake,
    ) -> ResultDb<Option<oneshot::Sender<()>>> {
        let mut beat = tokio::time::interval_at(Instant::now() + HEARTBEAT, HEARTBEAT);
        beat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut pending = None;
        loop {
            // Only a blocked operation, not an idle client, has a deadline.
            let request = tokio::select! {
                biased;
                _ = beat.tick() => {
                    timeout(TIMEOUT, self.heartbeat()).await.map_err(|_| Error::JournalTimeout)??;
                    continue;
                }
                r = async { match pending.take() { Some(r) => Some(r), None => rx.recv().await } } => r,
                result = wake.next() => {
                    result?;
                    timeout(TIMEOUT, self.refresh()).await.map_err(|_| Error::JournalTimeout)??;
                    continue;
                }
            };
            let request = match request {
                Some(Request::Stop(reply)) => return Ok(Some(reply)),
                None => return Ok(None),
                Some(request) => request,
            };
            timeout(TIMEOUT, async {
                match request {
                    Request::Append(_, _, _) => {
                        pending = self.commit_batch(request, &mut rx).await?;
                    }
                    Request::Refresh(reply) => {
                        self.refresh().await?;
                        let _ = reply.send(());
                    }
                    Request::Coordinator(reply) => {
                        let _ = reply.send(self.check_owner(true).await?);
                    }
                    Request::Visible(index, reply) => {
                        let waiting = self.client.one("SELECT COUNT(*) FROM {db}nodes WHERE id<>? AND applied<? AND expires>{now}", vec![Int(self.id),Int(index)]).await?.number(0)?;
                        let _ = reply.send(waiting == 0);
                    }
                    Request::Stop(_) => unreachable!(),
                }
                Ok::<_, Error>(())
            }).await.map_err(|_| Error::JournalTimeout)??;
        }
    }

    // A read, visibility barrier, shutdown or change in required ownership ends
    // the batch. Keep a journal position per command for replay and fences.
    async fn commit_batch(
        &mut self,
        first: Request,
        rx: &mut mpsc::Receiver<Request>,
    ) -> ResultDb<Option<Request>> {
        const MAX_ENTRIES: usize = 32;
        const MAX_BYTES: usize = 2 * 1024 * 1024;
        let Request::Append(command, coordinator, reply) = first else {
            unreachable!()
        };
        if reply.is_closed() {
            return Ok(None);
        }
        let first = Entry::Command(command);
        let data = rmp_serde::to_vec_named(&first)?;
        let mut size = data.len();
        let mut encoded = vec![data];
        let mut entries = vec![(first, reply)];
        let mut pending = None;
        // Serialize before taking the global ordering lock. Give other ready
        // publishers one scheduling turn without waiting on a batching timer.
        if rx.is_empty() && !coordinator {
            tokio::task::yield_now().await;
        }
        while entries.len() < MAX_ENTRIES && size < MAX_BYTES {
            match rx.try_recv() {
                Ok(Request::Append(cmd, required, tx)) if required == coordinator => {
                    if tx.is_closed() {
                        continue;
                    }
                    let entry = Entry::Command(cmd);
                    let data = rmp_serde::to_vec_named(&entry)?;
                    size += data.len();
                    encoded.push(data);
                    entries.push((entry, tx));
                }
                other => {
                    pending = other.ok();
                    break;
                }
            }
        }
        let base = if let Driver::Postgres(client) = &self.client {
            let Some(base) =
                Self::commit_postgres(client, self.id, &self.token, coordinator, &encoded).await?
            else {
                for (_, reply) in entries {
                    let _ = reply.send(None);
                }
                return Ok(pending);
            };
            base
        } else {
            let pos = self.lock().await?;
            if !self.check_owner(coordinator).await? {
                self.client.finish(false).await?;
                for (_, reply) in entries {
                    let _ = reply.send(None);
                }
                return Ok(pending);
            }
            let end = pos + encoded.len() as i64;
            self.client
                .exec("UPDATE {db}head SET pos=?", vec![Int(end)])
                .await?;
            let rows = encoded
                .into_iter()
                .enumerate()
                .map(|(i, data)| [Int(pos + i as i64 + 1), Data(Some(data))])
                .collect();
            self.client.insert_rows("journal (pos,data)", rows).await?;
            self.client.finish(true).await?;
            pos
        };
        self.catch_up(base).await?;
        for (i, (entry, tx)) in entries.into_iter().enumerate() {
            let result = self.apply(base + i as i64 + 1, entry)?;
            let _ = tx.send(result);
        }
        Ok(pending)
    }

    // tokio-postgres sends queries in first-poll order. Pipeline these three
    // commands on one connection, but keep the ownership check in a separate
    // statement: READ COMMITTED needs a fresh snapshot after the lock wait.
    async fn commit_postgres(
        client: &tokio_postgres::Client,
        id: i64,
        token: &[u8; 16],
        coordinator: bool,
        encoded: &[Vec<u8>],
    ) -> ResultDb<Option<i64>> {
        use tokio_postgres::types::{ToSql, Type};
        let params: &[(&(dyn ToSql + Sync), Type)] = &[
            (&id, Type::INT8),
            (token, Type::BYTEA),
            (&encoded, Type::BYTEA_ARRAY),
            (&coordinator, Type::BOOL),
        ];
        let ((), rows, ()) = tokio::try_join!(
            biased;
            client.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED; SELECT pos FROM mqextended.head FOR UPDATE"),
            client.query_typed("WITH owner AS (
                SELECT NOT $4 OR NOT EXISTS (
                    SELECT 1 FROM mqextended.nodes WHERE id < $1 AND expires > clock_timestamp()
                ) AS eligible
                FROM mqextended.nodes WHERE id=$1 AND token=$2 AND expires>clock_timestamp()
            ), advanced AS (
                UPDATE mqextended.head SET pos=pos+cardinality($3)
                WHERE (SELECT eligible FROM owner)
                RETURNING pos-cardinality($3) AS base
            ), written AS (
                INSERT INTO mqextended.journal (pos,data)
                SELECT base + n, data FROM advanced, unnest($3) WITH ORDINALITY AS batch(data,n)
            ) SELECT base, CASE WHEN base IS NOT NULL THEN
                pg_notify('mqextended_changed',current_setting('mqx.node_id'))
            END FROM owner LEFT JOIN advanced ON true", params),
            client.batch_execute("COMMIT"),
        )?;
        let row = rows.first().ok_or(Error::Fenced)?;
        match row.try_get(0)? {
            None if !coordinator => Err(Error::BadRow),
            position => Ok(position),
        }
    }

    async fn stop(&mut self) -> ResultDb<()> {
        let now = self.now();
        let pos = self.lock().await?;
        self.check_owner(false).await?;
        let end = self.retire(pos, self.id, now).await?;
        let last = self
            .client
            .one("SELECT COUNT(*) FROM {db}nodes", vec![])
            .await?
            .number(0)?
            == 0;
        self.client.finish(true).await?;
        if last {
            self.drain_rows(end).await?;
        }
        Ok(())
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
    async fn replay(&mut self, end: i64) -> ResultDb<bool> {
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
                let applied = self.apply(row.number(0)?, entry)?;
                fence |= applied.is_some_and(|result| result.reply.dynamic_security_mutated());
            }
            if self.applied != until {
                return Err(Error::Gap(self.applied));
            }
        }
        Ok(fence)
    }
    async fn catch_up(&mut self, end: i64) -> ResultDb<()> {
        let fence = self.replay(end).await?;
        // Only visibility fences need an immediate acknowledgement. Ordinary
        // progress is saved by the heartbeat before journal truncation.
        if fence {
            self.client
                .exec(
                    "UPDATE {db}nodes SET applied=GREATEST(applied,?) WHERE id=? AND token=?",
                    vec![Int(end), Int(self.id), Token(self.token)],
                )
                .await?;
            self.client.flush_oracle().await?;
        }
        Ok(())
    }
    fn apply(&mut self, index: i64, entry: Entry) -> ResultDb<Option<Applied>> {
        // The lease task and journal run independently. Do not dispatch
        // effects if a stalled commit returns after the local deadline.
        if self
            .renew
            .borrow()
            .is_some_and(|until| Instant::now() >= until)
        {
            return Err(Error::LeaseTimeout);
        }
        if index != self.applied + 1 {
            return Err(Error::Gap(self.applied));
        }
        let mut machine = self.view.machine.write().unwrap();
        machine.state.track_entry(index);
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
        Ok(reply)
    }

    async fn heartbeat(&mut self) -> ResultDb<()> {
        if self.members().await? {
            // Registration may have changed during lock acquisition. Retire
            // only rows still expired after we hold the ordering lock.
            let pos = self.lock().await?;
            self.check_owner(false).await?;
            self.retire(pos, 0, self.now()).await?;
            self.client.finish(true).await?;
        }
        self.refresh().await
    }
}
