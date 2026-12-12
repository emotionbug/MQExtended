//! PostgreSQL is the sole authority. Each broker tails committed MQTT commands
//! into the same state machine used by Raft. LISTEN is only a wakeup: recovery,
//! delivery order and ownership never depend on a notification being received.

use std::{future::poll_fn, io, path::PathBuf};

use openssl::ssl::{SslConnector, SslMethod};
use postgres_openssl::MakeTlsConnector;
use tokio::time::{interval, timeout, timeout_at};
use tokio_postgres::{
    AsyncMessage, Client, Transaction,
    config::{Host, SslMode},
};

use super::*;
use crate::sys::NodeSample;

const HEARTBEAT: Duration = Duration::from_secs(1);
// Stop locally before PostgreSQL can replace the owner (six seconds).
const LOCAL_LEASE: Duration = Duration::from_secs(4);
pub(super) const TIMEOUT: Duration = Duration::from_secs(5);
const SNAPSHOT_ENTRIES: i64 = 8192;
const SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedDatabaseConfig {
    pub node_id: i64,
    /// File containing a PostgreSQL URL or keyword/value connection string.
    pub connection_file: PathBuf,
    pub cafile: Option<PathBuf>,
}

impl SharedDatabaseConfig {
    /// Check the connection file and trust roots without opening a connection.
    pub fn validate(&self) -> Result<(), ClusterError> {
        self.settings().map(|_| ())
    }

    fn settings(&self) -> Result<(tokio_postgres::Config, MakeTlsConnector), ClusterError> {
        if self.node_id <= 0 {
            return Err(ClusterError::InvalidConfig(
                "shared_database.node_id must be positive".into(),
            ));
        }
        let secret = std::fs::read_to_string(&self.connection_file).map_err(|error| {
            ClusterError::InvalidConfig(format!(
                "cannot read shared_database.connection_file: {error}"
            ))
        })?;
        let mut config: tokio_postgres::Config = secret.trim().parse().map_err(|_| {
            ClusterError::InvalidConfig("invalid PostgreSQL connection string".into())
        })?;
        if config.get_hosts().is_empty() || config.get_dbname().is_none_or(str::is_empty) {
            return Err(ClusterError::InvalidConfig(
                "PostgreSQL host and dbname are required".into(),
            ));
        }
        if config.get_ssl_mode() == SslMode::Disable {
            let local = config.get_hosts().iter().all(|host| match host {
                Host::Tcp(host) => host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()),
                #[cfg(unix)]
                Host::Unix(_) => true,
            });
            if !local
                || config.get_hostaddrs().iter().any(|ip| !ip.is_loopback())
                || self.cafile.is_some()
            {
                return Err(ClusterError::InvalidConfig(
                    "sslmode=disable requires a loopback IP or Unix socket and no cafile".into(),
                ));
            }
        } else {
            config.ssl_mode(SslMode::Require);
        }
        let mut tls = SslConnector::builder(SslMethod::tls()).map_err(io::Error::other)?;
        if let Some(path) = &self.cafile {
            tls.set_ca_file(path).map_err(io::Error::other)?;
        }
        config
            .application_name("mqextended")
            .connect_timeout(TIMEOUT);
        Ok((config, MakeTlsConnector::new(tls.build())))
    }
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("PostgreSQL: {0}")]
    Postgres(#[from] tokio_postgres::Error),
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

impl Database {
    pub(super) async fn start(
        config: SharedDatabaseConfig,
        machine: Machine,
    ) -> Result<Self, ClusterError> {
        let (settings, tls) = tokio::task::spawn_blocking(move || config.settings())
            .await
            .map_err(io::Error::other)??;
        let (client, mut connection) = timeout(TIMEOUT, settings.connect(tls))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PostgreSQL connect timeout"))?
            .map_err(io::Error::other)?;
        let wake = Arc::new(Notify::new());
        let waker = wake.clone();
        let local = machine.owner.node.to_string();
        let reader = tokio::spawn(async move {
            while let Some(message) = poll_fn(|cx| connection.poll_message(cx)).await {
                if let AsyncMessage::Notification(notification) = message?
                    && notification.payload() != local
                {
                    waker.notify_one();
                }
            }
            Ok::<_, tokio_postgres::Error>(())
        });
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
                    io::Error::new(io::ErrorKind::TimedOut, "PostgreSQL startup timeout").into(),
                );
            }
        }
        tokio::spawn(async move {
            let mut beat = interval(HEARTBEAT);
            beat.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut reader = reader;
            loop {
                let deadline = worker.renew.borrow().expect("registered database lease");
                let step = async {
                    tokio::select! {
                        biased;
                        disconnected = &mut reader => match disconnected {
                            Ok(Err(error)) => Err(Error::Postgres(error)),
                            _ => Err(Error::Fenced),
                        },
                        _ = beat.tick() => worker.heartbeat().await.map(|()| true),
                        request = rx.recv() => worker.handle(request).await,
                        _ = wake.notified() => worker.refresh().await.map(|()| true),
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
            reader.abort();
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
        let uncertain = || ClusterError::WriteUncertain("PostgreSQL response lost".into());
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

    pub(super) async fn submit(
        &self,
        command: Command,
        coordinator: bool,
    ) -> Result<Option<Applied>, ClusterError> {
        self.request(|reply| Request::Append(Box::new(command), coordinator, reply))
            .await
    }

    pub(super) async fn refresh(&self) -> Result<(), ClusterError> {
        self.request(Request::Refresh).await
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
    client: Client,
    id: i64,
    token: [u8; 16],
    view: Arc<View>,
    applied: i64,
    snapshot_at: i64,
    bytes: usize,
    renew: watch::Sender<Option<Instant>>,
}

// Lock before checking the incarnation. A sequence alone would order allocation,
// not commits, and could let a tailer skip an earlier uncommitted row.
async fn lock(tx: &Transaction<'_>) -> ResultDb<()> {
    tx.query_one("SELECT FROM mqextended.head FOR UPDATE", &[])
        .await?;
    Ok(())
}

async fn append(tx: &Transaction<'_>, data: &[u8]) -> ResultDb<i64> {
    let row = tx
        .query_one(
            "WITH next AS (UPDATE mqextended.head SET pos=pos+1 RETURNING pos)
             INSERT INTO mqextended.journal SELECT pos, $1 FROM next
             RETURNING pos, pg_notify('mqextended_changed', current_setting('mqx.node_id'))",
            &[&data],
        )
        .await?;
    Ok(row.get(0))
}

// The node removal and its ordered disconnects (wills, offline queues, etc.)
// commit together, before a new incarnation can claim the same node ID.
async fn retire(tx: &Transaction<'_>, leaving: Option<i64>, now: Duration) -> ResultDb<()> {
    let rows = tx
        .query(
            "DELETE FROM mqextended.nodes WHERE expires <= clock_timestamp() OR id=$1 RETURNING id",
            &[&leaving],
        )
        .await?;
    for row in rows {
        let node = row.get::<_, i64>(0) as u64;
        append(tx, &rmp_serde::to_vec_named(&Entry::Lost { node, now })?).await?;
    }
    Ok(())
}

impl Worker {
    async fn initialize(&mut self) -> ResultDb<()> {
        self.client
            .batch_execute(
                "SET synchronous_commit=on;
             SET statement_timeout='4s';
             SET idle_in_transaction_session_timeout='4s';
             LISTEN mqextended_changed",
            )
            .await?;
        self.client
            .query_one(
                "SELECT set_config('mqx.node_id', $1, false)",
                &[&self.id.to_string()],
            )
            .await?;
        let tx = self.client.transaction().await?;
        tx.batch_execute(include_str!("database.sql")).await?;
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
        ))?;
        let version = i32::from(STATE_VERSION);
        let first = tx.execute(
            "INSERT INTO mqextended.head (version, settings) VALUES ($1,$2) ON CONFLICT DO NOTHING",
            &[&version, &settings],
        ).await? != 0;
        let head = tx
            .query_one(
                "SELECT version, settings, snapshot_pos, snapshot FROM mqextended.head FOR UPDATE",
                &[],
            )
            .await?;
        if head.get::<_, i32>(0) != version || head.get::<_, &[u8]>(1) != settings {
            return Err(ClusterError::InvalidConfig(
                "shared database state version or broker limits differ".into(),
            )
            .into());
        }
        self.applied = head.get(2);
        self.snapshot_at = self.applied;
        if first {
            append(
                &tx,
                &rmp_serde::to_vec_named(&Entry::Command(Box::new(Command::ReloadLimits(limits))))?,
            )
            .await?;
        }
        retire(&tx, None, wall_now()).await?;
        let deadline = Instant::now() + LOCAL_LEASE;
        if tx
            .execute(
                "INSERT INTO mqextended.nodes (id,token,applied,expires)
             VALUES ($1,$2,$3,clock_timestamp()+interval '6 seconds') ON CONFLICT DO NOTHING",
                &[&self.id, &&self.token[..], &self.applied],
            )
            .await?
            == 0
        {
            return Err(ClusterError::InvalidConfig(
                "shared_database.node_id already in use".into(),
            )
            .into());
        }
        tx.commit().await?;
        if let Some(snapshot) = head.get::<_, Option<&[u8]>>(3) {
            self.view.machine.write().unwrap().restore(snapshot)?;
        }
        self.refresh().await?;
        self.members().await?;
        if Instant::now() >= deadline {
            return Err(Error::Fenced);
        }
        self.renew.send_replace(Some(deadline));
        Ok(())
    }

    async fn members(&self) -> ResultDb<()> {
        let rows = self
            .client
            .query(
                "SELECT id, sample FROM mqextended.nodes WHERE expires > clock_timestamp()",
                &[],
            )
            .await?;
        let mut nodes = BTreeMap::new();
        for row in rows {
            nodes.insert(
                row.get::<_, i64>(0) as u64,
                row.get::<_, Option<&[u8]>>(1)
                    .map(rmp_serde::from_slice)
                    .transpose()?,
            );
        }
        let mut members = self.view.members.write().unwrap();
        members.coordinator = nodes.keys().next().copied();
        members.nodes = nodes;
        Ok(())
    }

    async fn handle(&mut self, request: Option<Request>) -> ResultDb<bool> {
        match request {
            Some(Request::Append(command, coordinator, reply)) => {
                if reply.is_closed() {
                    return Ok(true);
                }
                let entry = Entry::Command(command);
                let data = rmp_serde::to_vec_named(&entry)?;
                let tx = self.client.transaction().await?;
                lock(&tx).await?;
                let row = tx.query_opt(
                    "SELECT NOT $3 OR id=(SELECT min(id) FROM mqextended.nodes WHERE expires > clock_timestamp())
                     FROM mqextended.nodes WHERE id=$1 AND token=$2 AND expires > clock_timestamp()",
                    &[&self.id, &&self.token[..], &coordinator],
                ).await?.ok_or(Error::Fenced)?;
                if !row.get::<_, bool>(0) {
                    tx.rollback().await?;
                    let _ = reply.send(None);
                    return Ok(true);
                }
                let index = append(&tx, &data).await?;
                let size = data.len();
                drop(data);
                tx.commit().await?;
                self.catch_up(index - 1).await?;
                let applied = self.apply(index, entry, size)?;
                let _ = reply.send(applied);
            }
            Some(Request::Refresh(reply)) => {
                self.refresh().await?;
                let _ = reply.send(());
            }
            Some(Request::Visible(index, reply)) => {
                let row = self
                    .client
                    .query_one(
                        "SELECT NOT EXISTS (SELECT FROM mqextended.nodes
                     WHERE id<>$1 AND applied<$2 AND expires > clock_timestamp())",
                        &[&self.id, &index],
                    )
                    .await?;
                let _ = reply.send(row.get(0));
            }
            stop @ (Some(Request::Stop(_)) | None) => {
                let now = self.now();
                let tx = self.client.transaction().await?;
                lock(&tx).await?;
                tx.query_opt(
                    "SELECT id FROM mqextended.nodes WHERE id=$1 AND token=$2",
                    &[&self.id, &&self.token[..]],
                )
                .await?
                .ok_or(Error::Fenced)?;
                retire(&tx, Some(self.id), now).await?;
                // A rolling shutdown can retire several nodes between two
                // heartbeats. Decide under the registration lock, not from the
                // cached peer list. Keep snapshot serialization outside it.
                let last = tx
                    .query_opt("SELECT FROM mqextended.nodes LIMIT 1", &[])
                    .await?
                    .is_none();
                tx.commit().await?;
                if last {
                    self.checkpoint().await?;
                }
                if let Some(Request::Stop(reply)) = stop {
                    let _ = reply.send(());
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
            .query_one("SELECT pos FROM mqextended.head", &[])
            .await?
            .get(0);
        self.catch_up(end).await
    }

    async fn catch_up(&mut self, end: i64) -> ResultDb<()> {
        if end < self.applied {
            return Err(Error::Gap(self.applied));
        }
        if end == self.applied {
            return Ok(());
        }
        let rows = self
            .client
            .query_raw(
                "SELECT pos, data FROM mqextended.journal WHERE pos>$1 AND pos<=$2 ORDER BY pos",
                [&self.applied, &end],
            )
            .await?;
        tokio::pin!(rows);
        let mut fence = false;
        while let Some(row) = rows.next().await {
            let row = row?;
            let data = row.get::<_, &[u8]>(1);
            let entry = rmp_serde::from_slice(data)?;
            fence |= matches!(&entry, Entry::Command(cmd) if ReplicatedLog::needs_fence(cmd));
            let applied = self.apply(row.get(0), entry, data.len())?;
            fence |= applied.is_some_and(|result| result.reply.dynamic_security_mutated());
        }
        if self.applied != end {
            return Err(Error::Gap(self.applied));
        }
        // Only visibility fences need immediate acknowledgement. The lease
        // renewal persists ordinary progress for safe checkpoint truncation.
        if fence {
            self.client
                .execute(
                    "UPDATE mqextended.nodes SET applied=$3 WHERE id=$1 AND token=$2",
                    &[&self.id, &&self.token[..], &end],
                )
                .await?;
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
                machine.on_node_event_with_time(
                    NodeEvent {
                        index: index as u64,
                        node_id: node,
                        status: NodeStatus::Down,
                        occurred_at: now,
                    },
                    Some(now),
                );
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
        let tx = self.client.transaction().await?;
        lock(&tx).await?;
        if tx.execute(
            "UPDATE mqextended.nodes SET expires=clock_timestamp()+interval '6 seconds', applied=$3, sample=$4
             WHERE id=$1 AND token=$2 AND expires>clock_timestamp()",
            &[&self.id, &&self.token[..], &self.applied, &sample],
        ).await? == 0 {
            return Err(Error::Fenced);
        }
        retire(&tx, None, now).await?;
        tx.commit().await?;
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
            .execute(
                "UPDATE mqextended.head SET snapshot=$1, snapshot_pos=$2 WHERE snapshot_pos<$2",
                &[&snapshot, &self.applied],
            )
            .await?;
        self.snapshot_at = self.applied;
        self.bytes = 0;
        Ok(())
    }

    async fn compact(&mut self) -> ResultDb<()> {
        if self.applied - self.snapshot_at >= SNAPSHOT_ENTRIES || self.bytes >= SNAPSHOT_BYTES {
            self.checkpoint().await?;
        }
        // Never skip a live broker's send/takeover effects. New registrations
        // start at the current snapshot and cannot lower the deletion floor.
        self.client.execute(
            "DELETE FROM mqextended.journal WHERE pos <= LEAST(
                (SELECT snapshot_pos FROM mqextended.head), (SELECT min(applied) FROM mqextended.nodes))",
            &[],
        ).await?;
        Ok(())
    }
}
