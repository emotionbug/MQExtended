use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Cursor, IoSlice};
use std::net::SocketAddr;
use std::ops::Deref;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::future::BoxFuture;
use futures_util::stream::{BoxStream, Stream, StreamExt, unfold};
use openraft::alias::VoteOf;
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Timeout, Unreachable};
use openraft::network::v2::RaftNetworkV2;
use openraft::network::{RPCOption, RPCTypes, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, StreamAppendResult,
    TransferLeaderRequest, TransferLeaderResponse, VoteRequest, VoteResponse,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit, watch};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsStream;

use crate::ClusterError;
use crate::membership::{MemberRole, MembershipStatus};
use crate::mtls::{Tls, certificate_node, node_name};
use crate::mux::{CallError, Client};
use crate::node::Types;
use crate::snapshot::{Snapshot, atomic_write, open_private_file};
use crate::snapshot_file::SnapshotData;
use crate::survivor::{Incarnation, Probe, ProbeRequest, Record};

const MAGIC: &[u8; 4] = b"MQX3";
pub(crate) const CLUSTER_ID_FILE: &str = "cluster.id";
const HEADER_LEN: usize = 53;
// Fixed read-ahead for plaintext sessions, independent of the peer's frame length.
const SESSION_READ_AHEAD: usize = 4 * 1024;
// Bound copies for TLS and coalesce only this much ready session traffic at once.
pub(crate) const INLINE_FRAME_LEN: usize = 4 * 1024;
pub(crate) const READY_FRAMES: usize = 16;
pub(crate) const SESSION_HEADER_LEN: usize = 13;
pub(crate) const MAX_APPEND_ENTRIES: u64 = 128;
pub(crate) const APPEND_WINDOW: usize = 8;
pub(crate) const MAX_CONTROL_FRAME: usize = 64 * 1024;
const MAX_BODY_CAPACITY: usize = 3 * (crate::MAX_PACKET_SIZE + 2 * crate::PACKET_ENVELOPE);
const BODY_CAPACITY: usize = if MAX_BODY_CAPACITY < Semaphore::MAX_PERMITS {
    MAX_BODY_CAPACITY
} else {
    Semaphore::MAX_PERMITS
};
static BODY_BUDGET: Semaphore = Semaphore::const_new(BODY_CAPACITY);
static CONTROL_RESERVE: Semaphore = Semaphore::const_new(1024 * 1024);

fn configure_socket(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    // An idle inbound session may never read another frame from a peer
    // that vanished without sending FIN, but still holds an RPC slot.
    #[cfg(unix)]
    {
        use nix::sys::socket::{setsockopt, sockopt};

        setsockopt(stream, sockopt::KeepAlive, &true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            setsockopt(stream, sockopt::TcpKeepIdle, &60)?;
            setsockopt(stream, sockopt::TcpKeepInterval, &10)?;
            setsockopt(stream, sockopt::TcpKeepCount, &3)?;
        }
    }
    Ok(())
}

pub(crate) fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub(crate) fn encode<T: Serialize>(body: &T) -> io::Result<Vec<u8>> {
    rmp_serde::to_vec_named(body).map_err(invalid_data)
}

pub(crate) fn decode<T: DeserializeOwned>(body: &[u8]) -> io::Result<T> {
    let mut deserializer = rmp_serde::Deserializer::new(Cursor::new(body));
    deserializer.set_max_depth(64);
    let value = T::deserialize(&mut deserializer).map_err(invalid_data)?;
    if deserializer.position() != body.len() as u64 {
        return Err(invalid_data("trailing data in MessagePack frame"));
    }
    Ok(value)
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub(crate) enum Op {
    Append = 1,
    Vote,
    PreVote,
    Snapshot,
    Transfer,
    Write,
    ReadIndex,
    Lease,
    MeshRequest,
    MeshSend,
    Session,
    Retired,
    Incarnation,
}

impl TryFrom<u8> for Op {
    type Error = io::Error;

    fn try_from(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Append),
            2 => Ok(Self::Vote),
            3 => Ok(Self::PreVote),
            4 => Ok(Self::Snapshot),
            5 => Ok(Self::Transfer),
            6 => Ok(Self::Write),
            7 => Ok(Self::ReadIndex),
            8 => Ok(Self::Lease),
            9 => Ok(Self::MeshRequest),
            10 => Ok(Self::MeshSend),
            11 => Ok(Self::Session),
            12 => Ok(Self::Retired),
            13 => Ok(Self::Incarnation),
            _ => Err(invalid_data("unknown cluster RPC")),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) command: usize,
    pub(crate) append: usize,
    pub(crate) mesh: usize,
}

impl Limits {
    pub(crate) fn request(self, op: Op) -> usize {
        match op {
            Op::Append => self.append,
            Op::Write => self.command,
            Op::MeshRequest | Op::MeshSend => self.mesh,
            _ => MAX_CONTROL_FRAME,
        }
    }

    pub(crate) fn response(self, op: Op) -> usize {
        match op {
            Op::Write => self.append,
            Op::MeshRequest | Op::MeshSend => self.mesh,
            _ => MAX_CONTROL_FRAME,
        }
    }
}

#[derive(Default)]
struct PeerSlot {
    outgoing: Mutex<Option<Arc<Client>>>,
    incoming: Mutex<watch::Sender<()>>,
}

impl PeerSlot {
    fn idle(&self) -> bool {
        self.incoming
            .try_lock()
            .is_ok_and(|sender| sender.receiver_count() == 0)
            && self.outgoing.try_lock().is_ok_and(|client| {
                client
                    .as_ref()
                    .is_none_or(|client| Arc::strong_count(client) == 1)
            })
    }
}

pub(crate) struct Endpoint {
    pub(crate) node_id: u64,
    pub(crate) seeds: BTreeMap<u64, SocketAddr>,
    pub(crate) status: watch::Receiver<MembershipStatus>,
    digest: Arc<OnceLock<[u8; 32]>>,
    pin: Arc<Mutex<()>>,
    dir: PathBuf,
    pub(crate) tls: Option<Tls>,
    pub(crate) max_snapshot_size: u64,
    pub(crate) limits: Limits,
    request_timeout: Duration,
    slots: SyncMutex<BTreeMap<u64, Arc<PeerSlot>>>,
    closed: AtomicBool,
    recovery_timeout: Option<Duration>,
    incarnation: Option<Record>,
    mismatch_warned: SyncMutex<BTreeSet<u64>>,
}

impl Endpoint {
    pub(crate) fn new(
        node_id: u64,
        seeds: BTreeMap<u64, SocketAddr>,
        (dir, membership_digest): (PathBuf, Option<[u8; 32]>),
        status: watch::Receiver<MembershipStatus>,
        tls: Option<Tls>,
        max_snapshot_size: u64,
        (limits, request_timeout): (Limits, Duration),
    ) -> Self {
        let digest = OnceLock::new();
        if let Some(membership_digest) = membership_digest {
            let _ = digest.set(membership_digest);
        }
        Self {
            node_id,
            seeds,
            status,
            digest: Arc::new(digest),
            pin: Arc::default(),
            dir,
            tls,
            max_snapshot_size,
            limits,
            request_timeout,
            slots: SyncMutex::default(),
            closed: AtomicBool::new(false),
            recovery_timeout: None,
            incarnation: None,
            mismatch_warned: SyncMutex::default(),
        }
    }

    pub(crate) fn set_recovery(&mut self, timeout: Option<Duration>, record: Option<Record>) {
        self.recovery_timeout = timeout;
        self.incarnation = record;
    }

    pub(crate) fn digest(&self) -> Option<[u8; 32]> {
        self.digest.get().copied()
    }

    pub(crate) fn identity(&self) -> Option<Incarnation> {
        self.incarnation
            .as_ref()
            .and_then(|record| record.identity.clone())
            .or_else(|| self.digest().map(Incarnation::original))
    }

    pub(crate) fn record(&self) -> Option<&Record> {
        self.incarnation.as_ref()
    }

    pub(crate) fn recovery_timeout(&self) -> Option<Duration> {
        self.recovery_timeout
    }

    fn known_probe_peer(&self, id: u64) -> bool {
        let status = self.status.borrow();
        self.knows_peer(&status, id)
    }

    fn knows_peer(&self, status: &MembershipStatus, id: u64) -> bool {
        id != self.node_id
            && (self.seeds.contains_key(&id)
                || status.members.contains_key(&id)
                || status.desired.contains_key(&id))
    }

    fn is_session_peer(&self, status: &MembershipStatus, id: u64) -> bool {
        !status.retired.contains(&id) && self.knows_peer(status, id)
    }

    pub(crate) fn observe_recovery_timeout(&self, from: u64, timeout: Option<Duration>) {
        // Check membership under the cache lock so a stale probe cannot
        // put a retired peer back after pruning.
        let mut warned = self.mismatch_warned.lock().unwrap();
        if !self.is_session_peer(&self.status.borrow(), from) {
            return;
        }
        if self.recovery_timeout == timeout {
            warned.remove(&from);
        } else if warned.insert(from) {
            tracing::warn!(peer = from, local = ?self.recovery_timeout, remote = ?timeout,
                "Cluster peer has different auto_recover or auto_recover_timeout settings");
        }
    }

    pub(crate) async fn query_incarnation(
        &self,
        id: u64,
        address: SocketAddr,
        repair: bool,
        deadline: Instant,
    ) -> io::Result<Probe> {
        timeout_at(deadline, async {
            let mut stream = self.connect(id, address, deadline).await?;
            self.header(&mut stream, id, Op::Incarnation).await?;
            write_control(
                &mut stream,
                &ProbeRequest {
                    timeout: self.recovery_timeout,
                    digest: self.digest(),
                    repair,
                    reuse_digest: true,
                },
            )
            .await?;
            stream.flush().await?;
            let mut info: Probe = self.limits.read_control(&mut stream).await?;
            info.resolve_history(|| self.identity())?;
            self.observe_recovery_timeout(id, info.timeout);
            Ok(info)
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    fn slot(&self, id: u64) -> io::Result<Arc<PeerSlot>> {
        let mut slots = self.slots.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let status = self.status.borrow();
        if status.retired.contains(&id) {
            return Err(invalid_data("retired node cannot open a cluster session"));
        }
        // A lagging replica might not know its new leader until after an
        // AppendEntries. Allow the exact same RPCs but give such peers no
        // persistent cache entry once their session is idle.
        if !self.knows_peer(&status, id) && !slots.contains_key(&id) {
            self.prune_slots(&status, &mut slots);
        }
        Ok(slots.entry(id).or_default().clone())
    }

    fn prune_slots(&self, status: &MembershipStatus, slots: &mut BTreeMap<u64, Arc<PeerSlot>>) {
        slots.retain(|&id, slot| {
            !status.retired.contains(&id)
                && (self.knows_peer(status, id) || Arc::strong_count(slot) > 1 || !slot.idle())
        });
    }

    pub(crate) fn prune_peers(&self) {
        let mut slots = self.slots.lock().unwrap();
        let mut warned = self.mismatch_warned.lock().unwrap();
        let status = self.status.borrow();
        // Dropping a retired peer's cached sender closes its incoming runner.
        self.prune_slots(&status, &mut slots);
        warned.retain(|&id| self.is_session_peer(&status, id));
    }

    pub(crate) fn address(&self, id: u64) -> Option<SocketAddr> {
        let status = self.status.borrow();
        if status.members.is_empty() {
            self.seeds.get(&id).copied()
        } else {
            status.members.get(&id).map(|member| member.address)
        }
    }

    async fn session(
        &self,
        node_id: u64,
        address: SocketAddr,
        deadline: Instant,
    ) -> io::Result<Arc<Client>> {
        let slot = self.slot(node_id)?;
        timeout_at(deadline, async {
            let mut session = slot.outgoing.lock().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if let Some(live) = session.as_ref().filter(|client| !client.is_closed()) {
                return Ok(live.clone());
            }
            // One TLS handshake per peer session, not a handshake-sized
            // future nested in every MQTT client's fast publish path.
            let live = Box::pin(async {
                let mut stream = self.connect(node_id, address, deadline).await?;
                self.header(&mut stream, node_id, Op::Session).await?;
                stream.flush().await?;
                if stream.read_u8().await? != 0 {
                    return Err(invalid_data("cluster peer refused session"));
                }
                Ok::<_, io::Error>(Client::start(stream, self.limits, self.request_timeout))
            })
            .await?;
            *session = Some(live.clone());
            Ok(live)
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    pub(crate) async fn call(
        &self,
        node_id: u64,
        op: Op,
        body: Bytes,
        deadline: Instant,
        connect_deadline: Instant,
    ) -> Result<Bytes, CallError> {
        let address = self
            .address(node_id)
            .ok_or_else(|| CallError::Unsent(invalid_data("unknown peer")))?;
        self.call_at(node_id, address, op, body, deadline, connect_deadline)
            .await
    }

    async fn call_at(
        &self,
        node_id: u64,
        address: SocketAddr,
        op: Op,
        body: Bytes,
        deadline: Instant,
        connect_deadline: Instant,
    ) -> Result<Bytes, CallError> {
        if body.len() > self.limits.request(op) {
            return Err(CallError::Unsent(invalid_data(
                "cluster request exceeds the configured size limit",
            )));
        }
        self.session(node_id, address, connect_deadline)
            .await
            .map_err(CallError::Unsent)?
            .call(op, body, deadline)
            .await
    }

    pub(crate) async fn accept_session(
        &self,
        from: u64,
        deadline: Instant,
    ) -> io::Result<watch::Receiver<()>> {
        let slot = self.slot(from)?;
        timeout_at(deadline, async {
            let incoming = slot.incoming.lock().await;
            // A dead TCP connection need not report EOF. Retire its runner
            // before admitting any requests from the successor.
            let _ = incoming.send(());
            incoming.closed().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if self.status.borrow().retired.contains(&from) {
                return Err(invalid_data("retired node cannot open a cluster session"));
            }
            Ok(incoming.subscribe())
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    pub(crate) async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        // A join cancelled by the listener's shutdown can still own the pin.
        // Join its publication before the node releases its data-directory lock.
        drop(self.pin.lock().await);
        let slots = std::mem::take(&mut *self.slots.lock().unwrap());
        for slot in slots.into_values() {
            if let Some(client) = slot.outgoing.lock().await.take() {
                client.close();
            }
        }
    }

    pub(crate) async fn query_retired(
        &self,
        id: u64,
        address: SocketAddr,
        deadline: Instant,
    ) -> io::Result<bool> {
        let result = timeout_at(deadline, async {
            let mut stream = self.connect(id, address, deadline).await?;
            self.header(&mut stream, id, Op::Retired).await?;
            stream.flush().await?;
            stream.read_u8().await
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        match result {
            0 => Ok(false),
            1 => Ok(true),
            2 => Err(io::ErrorKind::NotConnected.into()),
            _ => Err(invalid_data("invalid retired-node response")),
        }
    }

    async fn connect(
        &self,
        target: u64,
        address: SocketAddr,
        deadline: Instant,
    ) -> io::Result<Connection> {
        timeout_at(deadline, async {
            let stream = TcpStream::connect(address).await?;
            configure_socket(&stream)?;
            Ok(match &self.tls {
                Some(tls) => Connection::Tls(
                    tls.client()
                        .await
                        .connect(node_name(target)?, stream)
                        .await?
                        .into(),
                ),
                None => Connection::Plain(stream),
            })
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    pub(crate) async fn accept(&self, stream: TcpStream) -> io::Result<(Connection, u64, Op)> {
        configure_socket(&stream)?;
        let (mut stream, authenticated) = if let Some(tls) = &self.tls {
            let stream = tls.server().await.accept(stream).await?;
            let node_id = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(certificate_node)
                .ok_or_else(|| invalid_data("TLS certificate does not identify a cluster node"))?;
            (Connection::Tls(stream.into()), Some(node_id))
        } else {
            (Connection::Plain(stream), None)
        };
        // Bind the protocol sender to the authenticated TLS identity.
        let mut header = [0; HEADER_LEN];
        stream.read_exact(&mut header).await?;
        let (from, op, digest) = self.check_header(&header, authenticated)?;
        if matches!(op, Op::Incarnation) {
            if authenticated.is_none() && (!self.known_probe_peer(from) || from == self.node_id) {
                return Err(invalid_data(
                    "incarnation probe requires a configured plaintext peer",
                ));
            }
            return Ok((stream, from, op));
        }
        if self.digest.get().is_none() {
            if self.incarnation.is_some() || self.recovery_timeout.is_some() {
                return Err(invalid_data(
                    "recovery must establish the cluster identity before replication",
                ));
            }
            self.pin_identity(from, op, digest).await?;
        }
        if self.digest.get() != Some(&digest) {
            return Err(invalid_data("wrong cluster identity"));
        }
        Ok((stream, from, op))
    }

    async fn pin_identity(&self, from: u64, op: Op, digest: [u8; 32]) -> io::Result<()> {
        let pin = self.pin.clone().lock_owned().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if let Some(known) = self.digest.get() {
            return if *known == digest {
                Ok(())
            } else {
                Err(invalid_data("wrong cluster identity"))
            };
        }
        // Only a configured seed can establish a joining node's identity.
        if !matches!(op, Op::Session | Op::Snapshot)
            || !self.seeds.contains_key(&from)
            || from == self.node_id
        {
            return Err(invalid_data("join sender is not a configured seed"));
        }
        let dir = self.dir.clone();
        let identity = self.digest.clone();
        tokio::task::spawn_blocking(move || {
            // The connection's deadline can cancel its waiter, not an active
            // write. Hold the pin through the matching in-memory update.
            let _pin = pin;
            let pinned = match open_private_file(&dir.join(CLUSTER_ID_FILE)) {
                Ok(mut file) => {
                    // A past attempt may have renamed the marker before its
                    // directory sync failed. Finish it; never overwrite it.
                    use std::io::Read;

                    let mut pinned = [0; 32];
                    file.read_exact(&mut pinned)?;
                    if file.read(&mut [0])? != 0 {
                        return Err(invalid_data("invalid cluster identity"));
                    }
                    File::open(&dir)?.sync_all()?;
                    pinned
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    atomic_write(&dir, CLUSTER_ID_FILE, |file| {
                        std::io::Write::write_all(file, &digest)
                    })?;
                    digest
                }
                Err(error) => return Err(error),
            };
            let _ = identity.set(pinned);
            if pinned != digest {
                return Err(invalid_data("wrong cluster identity"));
            }
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }

    pub(crate) async fn header(
        &self,
        stream: &mut Connection,
        target: u64,
        op: Op,
    ) -> io::Result<()> {
        stream.write_all(&self.rpc_header(target, op)?).await
    }

    fn rpc_header(&self, target: u64, op: Op) -> io::Result<[u8; HEADER_LEN]> {
        let mut header = [0; HEADER_LEN];
        header[..4].copy_from_slice(MAGIC);
        if !matches!(op, Op::Incarnation) {
            header[4..36].copy_from_slice(
                self.digest
                    .get()
                    .ok_or_else(|| invalid_data("cluster identity is not established"))?,
            );
        }
        header[36..44].copy_from_slice(&self.node_id.to_be_bytes());
        header[44..52].copy_from_slice(&target.to_be_bytes());
        header[52] = op as u8;
        Ok(header)
    }

    fn check_header(
        &self,
        header: &[u8; HEADER_LEN],
        authenticated: Option<u64>,
    ) -> io::Result<(u64, Op, [u8; 32])> {
        let from = u64::from_be_bytes(header[36..44].try_into().unwrap());
        if authenticated.is_some_and(|id| id != from) {
            return Err(invalid_data(
                "cluster header does not match the TLS peer identity",
            ));
        }
        let op = Op::try_from(header[52])?;
        let digest = header[4..36].try_into().unwrap();
        if &header[..4] != MAGIC
            || (!matches!(op, Op::Incarnation)
                && self.digest.get().is_some_and(|known| *known != digest))
            || header[44..52] != self.node_id.to_be_bytes()
            || from == 0
        {
            return Err(invalid_data("wrong protocol or cluster identity"));
        }
        Ok((from, op, digest))
    }
}

// Inline to avoid a heap allocation for each short-lived Raft connection.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Connection {
    Plain(TcpStream),
    Tls(TlsStream<TcpStream>),
}

impl Connection {
    pub(crate) fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => stream.get_ref().0,
        }
    }

    pub(crate) fn split_session(self) -> (impl AsyncRead + Unpin, WriteHalf<Self>) {
        let plain = matches!(&self, Self::Plain(_));
        let (reader, writer) = tokio::io::split(self);
        let reader = if plain {
            SessionReader::Plain(BufReader::with_capacity(SESSION_READ_AHEAD, reader))
        } else {
            // rustls already buffers and decrypts full records.
            SessionReader::Tls(reader)
        };
        (reader, writer)
    }
}

enum SessionReader {
    Plain(BufReader<ReadHalf<Connection>>),
    Tls(ReadHalf<Connection>),
}

impl AsyncRead for SessionReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Tls(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        parts: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, parts),
            Self::Tls(stream) => {
                let first = parts.iter().find(|part| !part.is_empty());
                Pin::new(stream).poll_write(cx, first.map_or(&[], |part| &part[..]))
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        // rustls's vectored plaintext path allocates a Vec for multiple slices.
        matches!(self, Self::Plain(stream) if stream.is_write_vectored())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(crate) fn decode_session_header(header: [u8; SESSION_HEADER_LEN]) -> (u64, u8, u32) {
    (
        u64::from_be_bytes(header[..8].try_into().unwrap()),
        header[8],
        u32::from_be_bytes(header[9..].try_into().unwrap()),
    )
}

pub(crate) fn session_header(id: u64, tag: u8, len: usize) -> [u8; SESSION_HEADER_LEN] {
    let mut header = [0; SESSION_HEADER_LEN];
    header[..8].copy_from_slice(&id.to_be_bytes());
    header[8] = tag;
    header[9..].copy_from_slice(&(len as u32).to_be_bytes());
    header
}

// Reuse the coalescing buffer across writes. Vectored sockets never allocate it.
#[derive(Default)]
pub(crate) struct SessionFrame(Vec<u8>);

impl SessionFrame {
    pub(crate) async fn write(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        id: u64,
        tag: u8,
        body: &[u8],
    ) -> io::Result<()> {
        let header = session_header(id, tag, body.len());
        write_frame_parts(writer, &header, body, &mut self.0).await?;
        writer.flush().await
    }

    // The writer has already bounded the number and total size of ready frames.
    pub(crate) async fn write_mesh_requests(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        frames: &[(u64, Bytes)],
    ) -> io::Result<()> {
        let tag = Op::MeshRequest as u8;
        if let [(id, body)] = frames {
            return self.write(writer, *id, tag, body).await;
        }
        if writer.is_write_vectored() {
            let mut headers = [[0; SESSION_HEADER_LEN]; READY_FRAMES];
            let mut parts = [IoSlice::new(&[]); READY_FRAMES * 2];
            for (header, (id, body)) in headers.iter_mut().zip(frames) {
                *header = session_header(*id, tag, body.len());
            }
            let mut count = 0;
            for (header, (_, body)) in headers.iter().zip(frames) {
                parts[count] = IoSlice::new(header);
                count += 1;
                if !body.is_empty() {
                    parts[count] = IoSlice::new(body);
                    count += 1;
                }
            }
            write_frame_slices(writer, &mut parts[..count]).await?;
        } else {
            self.0.clear();
            self.0.reserve_exact(INLINE_FRAME_LEN);
            for (id, body) in frames {
                self.0
                    .extend_from_slice(&session_header(*id, tag, body.len()));
                self.0.extend_from_slice(body);
            }
            writer.write_all(&self.0).await?;
        }
        writer.flush().await
    }
}

async fn write_frame_parts(
    writer: &mut (impl AsyncWrite + Unpin),
    header: &[u8],
    body: &[u8],
    combined: &mut Vec<u8>,
) -> io::Result<()> {
    if body.is_empty() {
        return writer.write_all(header).await;
    }
    if writer.is_write_vectored() {
        let mut parts = [IoSlice::new(header), IoSlice::new(body)];
        return write_frame_slices(writer, &mut parts).await;
    }
    let total = header.len() + body.len();
    if total <= INLINE_FRAME_LEN {
        combined.clear();
        combined.reserve_exact(INLINE_FRAME_LEN);
        combined.extend_from_slice(header);
        combined.extend_from_slice(body);
        return writer.write_all(combined).await;
    }
    // Do not allocate or copy a large body to combine it with the header.
    writer.write_all(header).await?;
    writer.write_all(body).await
}

async fn write_frame_slices(
    writer: &mut (impl AsyncWrite + Unpin),
    mut remaining: &mut [IoSlice<'_>],
) -> io::Result<()> {
    while remaining.len() > 1 {
        let written = writer.write_vectored(remaining).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut remaining, written);
    }
    match remaining.first() {
        Some(tail) => writer.write_all(tail).await,
        None => Ok(()),
    }
}

pub(crate) async fn write_control<T: Serialize>(
    stream: &mut Connection,
    message: &T,
) -> io::Result<()> {
    let body = encode(message)?;
    if body.len() > MAX_CONTROL_FRAME {
        return Err(invalid_data("cluster control frame exceeds the size limit"));
    }
    stream.write_u32(body.len() as u32).await?;
    stream.write_all(&body).await
}

pub(crate) struct Frame {
    pub(crate) bytes: Bytes,
    _budget: SemaphorePermit<'static>,
}

impl Deref for Frame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Limits {
    pub(crate) async fn read_frame(
        self,
        stream: &mut (impl AsyncRead + Unpin),
        max: usize,
        append: bool,
    ) -> io::Result<Frame> {
        let len = stream.read_u32().await?;
        self.read_frame_body(stream, len, max, append).await
    }

    pub(crate) async fn read_frame_body(
        self,
        stream: &mut (impl AsyncRead + Unpin),
        len: u32,
        max: usize,
        append: bool,
    ) -> io::Result<Frame> {
        if len as usize > max {
            return Err(invalid_data("cluster frame exceeds the size limit"));
        }
        // The process-wide budget grows with configured packet sizes. Leave room
        // for one AppendEntries batch so admitted client writes can commit.
        let total = (self.append.max(self.mesh) * 3).clamp(32 * 1024 * 1024, BODY_CAPACITY);
        let ceiling = if append { total } else { total - self.append };
        let budget = BODY_BUDGET
            .try_acquire_many(len)
            .ok()
            .filter(|_| BODY_CAPACITY - BODY_BUDGET.available_permits() <= ceiling)
            .or_else(|| {
                (len as usize <= MAX_CONTROL_FRAME)
                    .then(|| CONTROL_RESERVE.try_acquire_many(len).ok())
                    .flatten()
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::WouldBlock, "cluster frame budget exhausted")
            })?;
        let mut buf = BytesMut::with_capacity(len as usize);
        let mut limited = stream.take(u64::from(len));
        while limited.limit() > 0 {
            if limited.read_buf(&mut buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(Frame {
            bytes: buf.freeze(),
            _budget: budget,
        })
    }

    pub(crate) async fn read_control<T: DeserializeOwned>(
        self,
        stream: &mut Connection,
    ) -> io::Result<T> {
        decode(&self.read_frame(stream, MAX_CONTROL_FRAME, false).await?)
    }
}

pub(crate) struct Network {
    pub(crate) endpoint: Arc<Endpoint>,
    pub(crate) append_timeout: Duration,
}

pub(crate) struct Peer {
    endpoint: Arc<Endpoint>,
    append_timeout: Duration,
    target: u64,
    address: Option<SocketAddr>,
}

impl RaftNetworkFactory<Types> for Network {
    type Network = Peer;

    async fn new_client(&mut self, target: u64, node: &openraft::BasicNode) -> Peer {
        Peer {
            endpoint: self.endpoint.clone(),
            append_timeout: self.append_timeout,
            target,
            address: node.addr.parse().ok(),
        }
    }
}

impl Peer {
    async fn call<Req, Res, Err>(
        &self,
        op: Op,
        req: &Req,
        option: &RPCOption,
        completion_timeout: Option<Duration>,
    ) -> Result<Res, RPCError<Types>>
    where
        Req: Serialize + Sync,
        Res: DeserializeOwned,
        Err: DeserializeOwned + std::error::Error + 'static,
    {
        let started = Instant::now();
        let connect_timeout = option.soft_ttl();
        let timeout = completion_timeout.unwrap_or(connect_timeout);
        let body = encode(req).map_err(unreachable)?;
        let response = self
            .endpoint
            .call_at(
                self.target,
                self.address().map_err(unreachable)?,
                op,
                body.into(),
                started + timeout,
                started + connect_timeout.min(timeout),
            )
            .await
            .map_err(|error| {
                let error = io::Error::from(error);
                if matches!(op, Op::Append) && error.kind() == io::ErrorKind::TimedOut {
                    RPCError::Timeout(Timeout {
                        action: RPCTypes::AppendEntries,
                        id: self.endpoint.node_id,
                        target: self.target,
                        timeout: started.elapsed(),
                    })
                } else {
                    unreachable(error)
                }
            })?;
        let result: Result<Res, Err> = decode(&response).map_err(unreachable)?;
        result.map_err(|error| RPCError::Unreachable(Unreachable::new(&error)))
    }

    fn address(&self) -> io::Result<SocketAddr> {
        self.address
            .ok_or_else(|| invalid_data("invalid Raft node address"))
    }

    async fn append(
        &self,
        request: AppendEntriesRequest<Types>,
        option: &RPCOption,
        completion_timeout: Option<Duration>,
    ) -> Result<AppendResult<Types>, RPCError<Types>> {
        let reply: StreamAppendResult<Types> = self
            .call::<_, _, openraft::errors::RaftError<Types>>(
                Op::Append,
                &request,
                option,
                completion_timeout,
            )
            .await?;
        Ok(reply.map_err(Into::into))
    }
}

fn unreachable(error: io::Error) -> RPCError<Types> {
    RPCError::Unreachable(Unreachable::new(&error))
}

impl RaftNetworkV2<Types> for Peer {
    type SnapshotData = SnapshotData;

    async fn append_entries(
        &mut self,
        req: AppendEntriesRequest<Types>,
        option: RPCOption,
    ) -> Result<AppendResult<Types>, RPCError<Types>> {
        let completion_timeout = (!req.entries.is_empty()).then_some(self.append_timeout);
        self.append(req, &option, completion_timeout).await
    }

    fn stream_append<'s, S>(
        &'s mut self,
        input: S,
        option: RPCOption,
    ) -> BoxFuture<
        's,
        Result<BoxStream<'s, Result<AppendResult<Types>, RPCError<Types>>>, RPCError<Types>>,
    >
    where
        S: Stream<Item = AppendEntriesRequest<Types>> + Send + Unpin + 'static,
    {
        let peer = &*self;
        Box::pin(async move {
            // The server queues append frames by session order. Buffer replies in
            // that order and stop at the first failed or partial acknowledgement.
            // Even an empty commit update or probe can wait behind a WAL
            // flush. HeartbeatWorker separately bounds its one-frame stream.
            let pipeline = input
                .map(move |request| {
                    let option = option.clone();
                    async move {
                        let last = request.last_log_id();
                        (
                            peer.append(request, &option, Some(peer.append_timeout))
                                .await,
                            last,
                        )
                    }
                })
                .buffered(APPEND_WINDOW);
            let output = unfold(Some(Box::pin(pipeline)), |state| async {
                let mut pipeline = state?;
                let (result, last) = pipeline.next().await?;
                let fully_acked = matches!(&result, Ok(Ok(acked)) if *acked == last);
                Some((result, fully_acked.then_some(pipeline)))
            });
            Ok(Box::pin(output) as BoxStream<'s, _>)
        })
    }

    async fn vote(
        &mut self,
        req: VoteRequest<Types>,
        option: RPCOption,
    ) -> Result<VoteResponse<Types>, RPCError<Types>> {
        self.call::<_, _, openraft::errors::RaftError<Types>>(Op::Vote, &req, &option, None)
            .await
    }

    async fn pre_vote(
        &mut self,
        req: VoteRequest<Types>,
        option: RPCOption,
    ) -> Result<VoteResponse<Types>, RPCError<Types>> {
        self.call::<_, _, openraft::errors::RaftError<Types>>(Op::PreVote, &req, &option, None)
            .await
    }

    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<Types>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<Types>, RPCError<Types>> {
        self.call::<_, _, openraft::errors::Fatal<Types>>(Op::Transfer, &req, &option, None)
            .await
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<Types>,
        snapshot: Snapshot,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<Types>, StreamingError<Types>> {
        let deadline = Instant::now() + option.soft_ttl();
        let send = async {
            let mut stream = self
                .endpoint
                .connect(self.target, self.address()?, deadline)
                .await?;
            self.endpoint
                .header(&mut stream, self.target, Op::Snapshot)
                .await?;
            write_control(&mut stream, &(vote, snapshot.meta)).await?;
            snapshot
                .snapshot
                .send(&mut stream, self.endpoint.max_snapshot_size)
                .await?;
            stream.flush().await?;
            self.endpoint
                .limits
                .read_control::<Result<SnapshotResponse<Types>, openraft::errors::Fatal<Types>>>(
                    &mut stream,
                )
                .await
        };
        tokio::select! {
            closed = cancel => Err(StreamingError::Closed(closed)),
            response = timeout_at(deadline, send) => {
                let response = response.map_err(|_| unreachable(io::ErrorKind::TimedOut.into()))?.map_err(unreachable)?;
                Ok(response.map_err(|error| RPCError::Unreachable(Unreachable::new(&error)))?)
            }
        }
    }
}

type Handler = dyn Fn(u64, Bytes) -> Pin<Box<dyn Future<Output = Result<Bytes, ClusterError>> + Send>>
    + Send
    + Sync;

/// Direct, unreplicated RPC. Mesh operations do not require a Raft leader or quorum.
#[derive(Clone)]
pub struct Mesh {
    pub(crate) endpoint: Arc<Endpoint>,
    pub(crate) stop: watch::Sender<bool>,
    handler: Arc<OnceLock<Box<Handler>>>,
    timeout: Duration,
}

impl Mesh {
    pub(crate) fn new(endpoint: Arc<Endpoint>, timeout: Duration) -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            endpoint,
            stop,
            handler: Arc::default(),
            timeout,
        }
    }

    /// Register the sole local mesh handler. It receives the sending node's ID and payload.
    pub fn register_handler<F, Fut>(&self, handler: F) -> Result<(), ClusterError>
    where
        F: Fn(u64, Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Bytes, ClusterError>> + Send + 'static,
    {
        self.handler
            .set(Box::new(move |from, body| Box::pin(handler(from, body))))
            .map_err(|_| ClusterError::MeshHandlerRegistered)
    }

    /// Mesh calls to the same peer are handled in the order queued by the sending node.
    pub async fn request(&self, node_id: u64, body: Bytes) -> Result<Bytes, ClusterError> {
        self.call(node_id, Op::MeshRequest, body).await
    }

    /// Pipeline requests in input order on one peer session, ignoring reply bodies.
    /// Success means every handler completed successfully within one request
    /// deadline. A failed group may have been partly handled and is not replayed.
    pub async fn request_many(
        &self,
        node_id: u64,
        mut bodies: Vec<Bytes>,
    ) -> Result<(), ClusterError> {
        match bodies.len() {
            0 => return Ok(()),
            1 => return self.request(node_id, bodies.pop().unwrap()).await.map(drop),
            _ => {}
        }
        let deadline = Instant::now() + self.timeout;
        let address = self.voter_address(node_id, deadline).await?;
        if bodies
            .iter()
            .any(|body| body.len() > self.endpoint.limits.mesh)
        {
            return Err(invalid_data("mesh body exceeds the cluster mesh limit").into());
        }
        let client = self
            .endpoint
            .session(node_id, address, deadline)
            .await
            .map_err(|source| Self::call_error(node_id, CallError::Unsent(source)))?;
        client
            .call_many(bodies, deadline)
            .await
            .map_err(|error| Self::call_error(node_id, error))
    }

    /// Send without waiting for the handler. Success means the bytes were handed
    /// to the socket; it does not prove the handler ran or make retries safe.
    pub async fn send(&self, node_id: u64, body: Bytes) -> Result<(), ClusterError> {
        self.call(node_id, Op::MeshSend, body).await.map(drop)
    }

    async fn call(&self, node_id: u64, op: Op, body: Bytes) -> Result<Bytes, ClusterError> {
        let deadline = Instant::now() + self.timeout;
        let address = self.voter_address(node_id, deadline).await?;
        if body.len() > self.endpoint.limits.mesh {
            return Err(invalid_data("mesh body exceeds the cluster mesh limit").into());
        }
        self.endpoint
            .call_at(node_id, address, op, body, deadline, deadline)
            .await
            .map_err(|error| Self::call_error(node_id, error))
    }

    async fn voter_address(
        &self,
        node_id: u64,
        deadline: Instant,
    ) -> Result<SocketAddr, ClusterError> {
        if *self.stop.borrow() {
            return Err(ClusterError::Shutdown);
        }
        if self.endpoint.status.borrow().members.is_empty() {
            let mut status = self.endpoint.status.clone();
            timeout_at(
                deadline,
                status.wait_for(|status| !status.members.is_empty()),
            )
            .await
            .map_err(|_| ClusterError::Deadline)?
            .map_err(|_| ClusterError::Shutdown)?;
        }
        self.endpoint
            .status
            .borrow()
            .members
            .get(&node_id)
            .filter(|member| member.role == MemberRole::Voter)
            .map(|member| member.address)
            .ok_or(ClusterError::UnknownNode(node_id))
    }

    fn call_error(node_id: u64, error: CallError) -> ClusterError {
        // The public mesh error makes neither form safe to replay.
        match error {
            CallError::Unsent(source) | CallError::Uncertain(source)
                if source.kind() == io::ErrorKind::TimedOut =>
            {
                ClusterError::MeshTimeout(node_id)
            }
            CallError::Unsent(source) | CallError::Uncertain(source) => {
                ClusterError::Unreachable { node_id, source }
            }
            CallError::Remote(source) => ClusterError::MeshHandler(source.to_string()),
        }
    }

    pub(crate) async fn handle(&self, from: u64, body: Bytes) -> Result<Bytes, ClusterError> {
        let handler = self
            .handler
            .get()
            .ok_or_else(|| ClusterError::MeshHandler("not registered".into()))?;
        handler(from, body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Leadership, LogId};

    #[tokio::test]
    async fn retired_peer_loses_its_idle_session_and_cannot_reopen_it() {
        let address = "127.0.0.1:1234".parse().unwrap();
        let (membership, status) = watch::channel(MembershipStatus::default());
        let deadline = Instant::now() + Duration::from_secs(2);
        let endpoint = Endpoint::new(
            1,
            BTreeMap::from([(2, address)]),
            (PathBuf::new(), Some([42; 32])),
            status,
            None,
            1,
            (
                Limits {
                    command: 1024,
                    append: 1024,
                    mesh: 1024,
                },
                Duration::from_secs(2),
            ),
        );
        let mut active = endpoint.accept_session(2, deadline).await.unwrap();
        let mut unknown = endpoint.accept_session(3, deadline).await.unwrap();
        for caller in 4..100 {
            drop(endpoint.accept_session(caller, deadline).await.unwrap());
        }
        assert_eq!(endpoint.slots.lock().unwrap().len(), 3);
        endpoint.observe_recovery_timeout(2, Some(Duration::from_secs(10)));
        membership.send_modify(|status| {
            status.retired.insert(2);
        });
        endpoint.prune_peers();
        assert!(active.changed().await.is_err());
        assert!(
            !unknown.has_changed().unwrap(),
            "a still-live session survives pruning"
        );
        let mut replacement = std::pin::pin!(endpoint.accept_session(3, deadline));
        assert!(futures_util::poll!(&mut replacement).is_pending());
        unknown.changed().await.unwrap();
        drop(unknown);
        replacement.await.unwrap();
        assert!(endpoint.accept_session(2, deadline).await.is_err());
    }

    #[test]
    fn cancelled_join_keeps_the_durable_identity_pinned() {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let dir = tempfile::tempdir().unwrap();
                let address = "127.0.0.1:1234".parse().unwrap();
                let endpoint = || {
                    Endpoint::new(
                        1,
                        BTreeMap::from([(2, address), (3, address)]),
                        (dir.path().to_path_buf(), None),
                        watch::channel(MembershipStatus::default()).1,
                        None,
                        1,
                        (
                            Limits {
                                command: 1024,
                                append: 1024,
                                mesh: 1024,
                            },
                            Duration::from_secs(2),
                        ),
                    )
                };
                let joining = endpoint();
                let (release, wait) = std::sync::mpsc::channel();
                let blocker = tokio::task::spawn_blocking(move || wait.recv());
                let mut first = Box::pin(joining.pin_identity(2, Op::Session, [42; 32]));
                assert!(futures_util::poll!(&mut first).is_pending());
                drop(first);
                release.send(()).unwrap();
                blocker.await.unwrap().unwrap();

                // The second endpoint models a previous attempt that renamed
                // the marker but failed before updating the in-memory value.
                for endpoint in [&joining, &endpoint()] {
                    let error = endpoint
                        .pin_identity(3, Op::Session, [17; 32])
                        .await
                        .unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    assert_eq!(endpoint.digest(), Some([42; 32]));
                }
                assert_eq!(
                    std::fs::read(dir.path().join(CLUSTER_ID_FILE)).unwrap(),
                    [42; 32]
                );
            });
    }

    #[tokio::test]
    async fn closed_endpoint_cannot_recreate_cached_sessions() {
        let address = "127.0.0.1:1234".parse().unwrap();
        let endpoint = Endpoint::new(
            1,
            BTreeMap::from([(2, address)]),
            (PathBuf::new(), Some([42; 32])),
            watch::channel(MembershipStatus::default()).1,
            None,
            1,
            (
                Limits {
                    command: 1024,
                    append: 1024,
                    mesh: 1024,
                },
                Duration::from_secs(2),
            ),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut incoming = endpoint.accept_session(2, deadline).await.unwrap();
        endpoint.close().await;
        assert!(incoming.changed().await.is_err());
        assert_eq!(
            endpoint
                .accept_session(2, deadline)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(endpoint.slots.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn idle_peer_sockets_send_kernel_keepalives() {
        use nix::sys::socket::{getsockopt, sockopt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint = |id| {
            Endpoint::new(
                id,
                BTreeMap::new(),
                (PathBuf::new(), Some([42; 32])),
                watch::channel(MembershipStatus::default()).1,
                None,
                1,
                (
                    Limits {
                        command: 1024,
                        append: 1024,
                        mesh: 1024,
                    },
                    Duration::from_secs(2),
                ),
            )
        };
        let (dialer, acceptor) = (endpoint(1), endpoint(2));
        let deadline = Instant::now() + Duration::from_secs(2);
        let connected = async {
            let mut stream = dialer.connect(2, address, deadline).await.unwrap();
            dialer.header(&mut stream, 2, Op::Session).await.unwrap();
            stream
        };
        let accepted = async {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.unwrap().0
        };
        let (client, server) = tokio::join!(connected, accepted);
        for socket in [client.tcp(), server.tcp()] {
            assert!(getsockopt(socket, sockopt::KeepAlive).unwrap());
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                assert_eq!(getsockopt(socket, sockopt::TcpKeepIdle).unwrap(), 60);
                assert_eq!(getsockopt(socket, sockopt::TcpKeepInterval).unwrap(), 10);
                assert_eq!(getsockopt(socket, sockopt::TcpKeepCount).unwrap(), 3);
            }
        }
    }

    #[tokio::test]
    async fn mesh_requests_pipeline_frames_and_wait_for_the_last_reply() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let members = BTreeMap::from([(
            2,
            crate::MemberStatus {
                address,
                role: MemberRole::Voter,
                liveness: crate::NodeStatus::Alive,
                state_versions: None,
            },
        )]);
        let status = watch::channel(MembershipStatus {
            members,
            ..MembershipStatus::default()
        })
        .1;
        let budget = Duration::from_secs(5);
        let endpoint = Arc::new(Endpoint::new(
            1,
            BTreeMap::new(),
            (PathBuf::new(), Some([42; 32])),
            status,
            None,
            1,
            (
                Limits {
                    command: 1024,
                    append: 1024,
                    mesh: 8192,
                },
                budget,
            ),
        ));
        let mesh = Mesh::new(endpoint.clone(), budget);
        let bodies = vec![
            Bytes::from_static(b"first"),
            Bytes::new(),
            Bytes::from(vec![7; INLINE_FRAME_LEN]),
            Bytes::from_static(b"last"),
        ];
        let expected = bodies.clone();
        let (partial, partial_sent) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut opening = [0; HEADER_LEN];
            socket.read_exact(&mut opening).await.unwrap();
            assert_eq!(opening, endpoint.rpc_header(2, Op::Session).unwrap());
            socket.write_u8(0).await.unwrap();

            // Every request must be readable before the first completion
            // without opening a second session.
            for (offset, body) in expected.into_iter().enumerate() {
                assert_eq!(socket.read_u64().await.unwrap(), offset as u64 + 1);
                assert_eq!(socket.read_u8().await.unwrap(), Op::MeshRequest as u8);
                assert_eq!(socket.read_u32().await.unwrap() as usize, body.len());
                let mut actual = vec![0; body.len()];
                socket.read_exact(&mut actual).await.unwrap();
                assert_eq!(actual.as_slice(), body.as_ref());
            }

            for id in 1..=3 {
                socket.write_u64(id).await.unwrap();
                socket.write_u8(0).await.unwrap();
                socket.write_u32(0).await.unwrap();
            }
            socket.write_u64(4).await.unwrap();
            partial.send(()).unwrap();
            released.await.unwrap();
            socket.write_u8(0).await.unwrap();
            socket.write_u32(2).await.unwrap();
            socket.write_all(b"ok").await.unwrap();
        });

        let mut batch = std::pin::pin!(mesh.request_many(2, bodies));
        tokio::select! {
            _ = &mut batch => panic!("mesh group finished before the last reply"),
            ready = partial_sent => ready.unwrap(),
        }
        assert!(futures_util::poll!(&mut batch).is_pending());
        release.send(()).unwrap();
        batch.await.unwrap();
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn vectored_frame_handles_short_writes_across_header_and_body() {
        #[derive(Default)]
        struct ShortWriter {
            bytes: Vec<u8>,
            vectored: usize,
        }

        impl AsyncWrite for ShortWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                let len = bytes.len().min(8);
                self.bytes.extend_from_slice(&bytes[..len]);
                Poll::Ready(Ok(len))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                parts: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored += 1;
                let mut remaining = 8;
                for part in parts {
                    let len = part.len().min(remaining);
                    self.bytes.extend_from_slice(&part[..len]);
                    remaining -= len;
                }
                Poll::Ready(Ok(8 - remaining))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut writer = ShortWriter::default();
        SessionFrame::default()
            .write(&mut writer, 0x102, 3, b"payload")
            .await
            .unwrap();
        assert_eq!(writer.vectored, 2);
        assert_eq!(
            &writer.bytes[..],
            b"\0\0\0\0\0\0\x01\x02\x03\0\0\0\x07payload"
        );
    }

    #[test]
    fn a_fork_rejects_old_raft_and_mesh_headers_but_accepts_the_probe() {
        let peers = BTreeMap::from([
            (1, "127.0.0.1:1234".parse().unwrap()),
            (2, "127.0.0.1:1235".parse().unwrap()),
        ]);
        let endpoint = |node, digest| {
            Endpoint::new(
                node,
                peers.clone(),
                (PathBuf::new(), Some(digest)),
                watch::channel(MembershipStatus::default()).1,
                None,
                1,
                (
                    Limits {
                        command: 1024,
                        append: 128 * 1024,
                        mesh: 1024,
                    },
                    Duration::from_secs(2),
                ),
            )
        };
        let original = Incarnation::original([42; 32]);
        let fork = original.clone().fork(2, Some(10)).unwrap();
        let old = endpoint(1, original.digest);
        let new = endpoint(2, fork.digest);
        for op in [
            Op::Session,
            Op::Append,
            Op::Vote,
            Op::Snapshot,
            Op::MeshSend,
            Op::Retired,
        ] {
            assert!(
                new.check_header(&old.rpc_header(2, op).unwrap(), Some(1))
                    .is_err()
            );
        }
        let probe = old.rpc_header(2, Op::Incarnation).unwrap();
        assert!(new.check_header(&probe, Some(1)).is_ok());
        assert!(new.check_header(&probe, Some(2)).is_err());
    }

    #[tokio::test]
    async fn append_stream_waits_for_a_delayed_empty_commit_update() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let limits = Limits {
            command: 1024,
            append: 128 * 1024,
            mesh: 1024,
        };
        let endpoint = Arc::new(Endpoint::new(
            1,
            BTreeMap::from([(2, address)]),
            (PathBuf::new(), Some([42; 32])),
            watch::channel(MembershipStatus::default()).1,
            None,
            1,
            (limits, Duration::from_secs(2)),
        ));
        let mut peer = Peer {
            endpoint: endpoint.clone(),
            append_timeout: Duration::from_secs(2),
            target: 2,
            address: Some(address),
        };
        let option = RPCOption::new(Duration::from_millis(100));
        let (finish, finished) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut stream = Connection::Plain(stream);
            let mut header = [0; HEADER_LEN];
            stream.read_exact(&mut header).await.unwrap();
            stream.write_u8(0).await.unwrap();
            for expected_entries in [1, 0] {
                let id = stream.read_u64().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), Op::Append as u8);
                let frame = limits
                    .read_frame(&mut stream, limits.append, true)
                    .await
                    .unwrap();
                let append: AppendEntriesRequest<Types> = decode(&frame).unwrap();
                assert_eq!(append.entries.len(), expected_entries);
                if expected_entries == 0 {
                    assert_eq!(append.prev_log_id, append.leader_commit);
                    assert!(append.leader_commit.is_some());
                }
                tokio::time::sleep(Duration::from_millis(125)).await;
                let reply: Result<StreamAppendResult<Types>, openraft::errors::RaftError<Types>> =
                    Ok(Ok(append.last_log_id()));
                stream.write_u64(id).await.unwrap();
                stream.write_u8(0).await.unwrap();
                write_control(&mut stream, &reply).await.unwrap();
            }
            // Stay connected without replying to the next request.
            finished.await.unwrap();
        });
        endpoint
            .session(2, address, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        let log_id = LogId::new(
            Leadership {
                term: 1,
                node_id: 1,
            },
            0,
        );
        let append = AppendEntriesRequest::<Types> {
            vote: VoteOf::<Types>::new_committed(1, 1),
            prev_log_id: None,
            entries: vec![openraft::alias::EntryOf::<Types> {
                log_id,
                payload: openraft::alias::EntryPayloadOf::<Types>::Blank,
            }],
            leader_commit: None,
        };
        let commit_update = AppendEntriesRequest {
            vote: append.vote,
            prev_log_id: Some(log_id),
            entries: vec![],
            leader_commit: Some(log_id),
        };
        let mut responses = peer
            .stream_append(
                futures_util::stream::iter([append, commit_update.clone()]),
                option.clone(),
            )
            .await
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                responses.next().await.unwrap().unwrap().unwrap(),
                Some(log_id)
            );
        }
        assert!(responses.next().await.is_none());
        drop(responses);

        assert!(matches!(
            tokio::time::timeout(
                Duration::from_millis(500),
                peer.append_entries(commit_update, option)
            )
            .await
            .expect("empty append must retain the heartbeat budget"),
            Err(RPCError::Timeout(Timeout {
                action: RPCTypes::AppendEntries,
                id: 1,
                target: 2,
                ..
            }))
        ));
        finish.send(()).unwrap();
        server.await.unwrap();
    }

    #[test]
    fn rpc_header_sender_is_bound_to_the_authenticated_identity() {
        let peers = BTreeMap::from([
            (1, "127.0.0.1:1234".parse().unwrap()),
            (2, "127.0.0.1:1235".parse().unwrap()),
        ]);
        let endpoint = |node_id| {
            Endpoint::new(
                node_id,
                peers.clone(),
                (PathBuf::new(), Some([42; 32])),
                watch::channel(MembershipStatus::default()).1,
                None,
                1,
                (
                    Limits {
                        command: 1024,
                        append: 128 * 1024,
                        mesh: 1024,
                    },
                    Duration::from_secs(2),
                ),
            )
        };
        let header = endpoint(1).rpc_header(2, Op::ReadIndex).unwrap();
        assert!(endpoint(2).check_header(&header, Some(1)).is_ok());
        assert!(endpoint(2).check_header(&header, Some(2)).is_err());
    }
}
