//! Redis transports shared by the go-auth backend and its caches.

use std::{
    collections::{HashMap, HashSet},
    io,
    ops::RangeInclusive,
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::net::{
    BACKEND_TIMEOUT,
    resp::{Connection, Value},
};

use super::backend::BackendError;

const SLOTS: u16 = 16384;
// go-redis v8 options.go: Options.init.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_IDLE_CONNECTIONS: usize = 64;

pub(crate) struct Client {
    password: String,
    mode: Mode,
    idle: Mutex<Option<Idle>>,
}

type Idle = HashMap<Arc<str>, Connection>;

enum Mode {
    Standalone {
        address: Arc<str>,
        db: i64,
    },
    Cluster {
        seeds: Vec<Arc<str>>,
        routes: Mutex<Routes>,
    },
}

type SlotRange = (RangeInclusive<u16>, Arc<str>);

#[derive(Default)]
struct Routes {
    ranges: Vec<SlotRange>,
    by_start: Vec<usize>,
    moved: HashMap<u16, Arc<str>>,
}

impl Routes {
    fn new(ranges: Vec<SlotRange>) -> Result<Self, BackendError> {
        let mut by_start: Vec<_> = (0..ranges.len()).collect();
        by_start.sort_unstable_by_key(|&index| *ranges[index].0.start());
        if by_start
            .windows(2)
            .any(|pair| ranges[pair[0]].0.end() >= ranges[pair[1]].0.start())
        {
            return Err(BackendError::new("overlapping Redis CLUSTER SLOTS ranges"));
        }
        Ok(Self {
            ranges,
            by_start,
            moved: HashMap::new(),
        })
    }

    fn address(&self, slot: Option<u16>) -> Option<&Arc<str>> {
        slot.and_then(|slot| {
            self.moved.get(&slot).or_else(|| {
                let index = self
                    .by_start
                    .partition_point(|&index| *self.ranges[index].0.start() <= slot);
                let (range, addr) = &self.ranges[self.by_start[index.checked_sub(1)?]];
                range.contains(&slot).then_some(addr)
            })
        })
        .or_else(|| self.ranges.first().map(|(_, addr)| addr))
    }
}

impl Client {
    pub(crate) fn standalone(address: String, password: String, db: i64) -> Self {
        Self {
            password,
            mode: Mode::Standalone {
                address: address.into(),
                db,
            },
            idle: Mutex::new(Some(HashMap::new())),
        }
    }

    pub(crate) fn cluster(addresses: Vec<String>, password: String) -> Self {
        Self {
            password,
            mode: Mode::Cluster {
                seeds: addresses.into_iter().map(Arc::from).collect(),
                routes: Mutex::default(),
            },
            idle: Mutex::new(Some(HashMap::new())),
        }
    }

    pub(crate) async fn ping(&self) -> Result<(), BackendError> {
        if let Mode::Cluster { seeds, routes } = &self.mode {
            self.refresh_routes(seeds, routes).await?;
        }
        match self.command(&[b"ping"], None).await? {
            Value::Simple(status) if status == b"PONG" => Ok(()),
            _ => Err(BackendError::new("invalid Redis PING response")),
        }
    }

    pub(crate) fn close(&self) {
        let idle = self
            .idle
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take();
        drop(idle);
    }

    // backends/redis.go: GetUser, GetSuperuser, CheckAcl and cache/cache.go:
    // checkRecord, setRecord reload the cluster state and retry on a redirect.
    pub(crate) async fn command(
        &self,
        parts: &[&[u8]],
        key: Option<&[u8]>,
    ) -> Result<Value, BackendError> {
        let (seeds, routes) = match &self.mode {
            Mode::Standalone { address, .. } => {
                return checked(self.send(address, parts, false).await?);
            }
            Mode::Cluster { seeds, routes } => (seeds, routes),
        };
        let slot = key.map(hash_slot);
        // A successful PING populated slots; if a slot was not in the
        // advertised ranges, try the first reachable seed or primary.
        let select = || {
            routes
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .address(slot)
                .or_else(|| seeds.first())
                .cloned()
                .ok_or_else(|| BackendError::new("redis: no cluster nodes"))
        };
        let mut address = select()?;
        let reply = match self.send(&address, parts, false).await {
            Ok(reply) => reply,
            Err(error) => {
                // A failed primary cannot send MOVED. Reload from another node
                // and retry only if it found a different owner for this slot.
                if self.refresh_routes(seeds, routes).await.is_err() {
                    return Err(error);
                }
                let updated = select()?;
                if updated == address {
                    return Err(error);
                }
                address = updated;
                self.send(&address, parts, false).await?
            }
        };
        let Value::Error(error) = &reply else {
            return Ok(reply);
        };
        let Some((redirect_slot, asking, target)) = redirect(error, &address) else {
            return checked(reply);
        };
        // ASK is temporary and applies only to the very next command on the
        // same connection. MOVED persists even if the topology refresh fails.
        let _ = self.refresh_routes(seeds, routes).await;
        if !asking {
            routes
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .moved
                .insert(redirect_slot, target.clone());
        }
        checked(self.send(&target, parts, asking).await?)
    }

    async fn refresh_routes(
        &self,
        seeds: &[Arc<str>],
        routes: &Mutex<Routes>,
    ) -> Result<(), BackendError> {
        tokio::time::timeout(BACKEND_TIMEOUT, self.load_routes(seeds, routes))
            .await
            .map_err(|_| BackendError::new("Redis cluster topology refresh timed out"))?
    }

    async fn load_routes(
        &self,
        seeds: &[Arc<str>],
        routes: &Mutex<Routes>,
    ) -> Result<(), BackendError> {
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();
        let mut push = |address: &Arc<str>| {
            if seen.insert(address.clone()) {
                candidates.push(address.clone());
            }
        };
        seeds.iter().for_each(&mut push);
        {
            let known = routes.lock().unwrap_or_else(|err| err.into_inner());
            known
                .ranges
                .iter()
                .map(|(_, addr)| addr)
                .for_each(&mut push);
            known.moved.values().for_each(push);
        }
        let mut last = BackendError::new("redis: no cluster nodes");
        for address in &candidates {
            match self
                .send(address, &[b"cluster", b"slots"], false)
                .await
                .and_then(checked)
                .and_then(|reply| parse_slots(reply, address))
                .and_then(Routes::new)
            {
                Ok(updated) => {
                    *routes.lock().unwrap_or_else(|err| err.into_inner()) = updated;
                    return Ok(());
                }
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    async fn send(
        &self,
        address: &Arc<str>,
        parts: &[&[u8]],
        asking: bool,
    ) -> Result<Value, BackendError> {
        let pooled = self
            .idle
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .as_mut()
            .ok_or_else(|| BackendError::new("Redis client is closed"))?
            .remove(address);
        let reused = pooled.is_some();
        let mut connection = match pooled {
            Some(connection) => connection,
            None => self.connect(address).await?,
        };
        // A cancelled or interrupted read drops its connection rather than
        // leaving a later caller to read its reply.
        let value = match self.execute(&mut connection, parts, asking).await {
            Ok(value) => value,
            Err(err)
                if reused
                    && matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::UnexpectedEof
                    ) =>
            {
                connection = self.connect(address).await?;
                self.execute(&mut connection, parts, asking)
                    .await
                    .map_err(redis_error)?
            }
            Err(err) => return Err(redis_error(err)),
        };
        let mut idle = self.idle.lock().unwrap_or_else(|err| err.into_inner());
        let Some(idle) = idle.as_mut() else {
            return Ok(value);
        };
        // Redis can advertise different node addresses across every failover;
        // retain a bounded working set, not a socket for each old address.
        if idle.len() == MAX_IDLE_CONNECTIONS
            && !idle.contains_key(address)
            && let Some(old) = idle.keys().next().cloned()
        {
            idle.remove(&old);
        }
        idle.insert(address.clone(), connection);
        Ok(value)
    }

    async fn connect(&self, address: &str) -> Result<Connection, BackendError> {
        let (host, port) = endpoint(address)
            .ok_or_else(|| BackendError::new(format!("invalid Redis address {address:?}")))?;
        let mut connection = Connection::connect_with_timeout(host, port, DIAL_TIMEOUT)
            .await
            .map_err(redis_error)?;
        if !self.password.is_empty() {
            checked(
                self.execute(&mut connection, &[b"auth", self.password.as_bytes()], false)
                    .await
                    .map_err(redis_error)?,
            )?;
        }
        if let Mode::Standalone { db, .. } = self.mode
            && db > 0
        {
            checked(
                self.execute(
                    &mut connection,
                    &[b"select", db.to_string().as_bytes()],
                    false,
                )
                .await
                .map_err(redis_error)?,
            )?;
        }
        Ok(connection)
    }

    async fn execute(
        &self,
        connection: &mut Connection,
        parts: &[&[u8]],
        asking: bool,
    ) -> io::Result<Value> {
        tokio::time::timeout(IO_TIMEOUT, async {
            if asking {
                let reply = connection.command_value(&[b"asking"]).await?;
                if matches!(reply, Value::Error(_)) {
                    return Ok(reply);
                }
            }
            connection.command_value(parts).await
        })
        .await?
    }
}

fn checked(value: Value) -> Result<Value, BackendError> {
    match value {
        Value::Error(err) => Err(BackendError::new(err)),
        value => Ok(value),
    }
}

fn redis_error(error: io::Error) -> BackendError {
    BackendError::new(error.to_string())
}

fn endpoint(address: &str) -> Option<(&str, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    Some((
        host.trim_start_matches('[').trim_end_matches(']'),
        port.parse().ok()?,
    ))
}

fn redirect(message: &str, origin: &str) -> Option<(u16, bool, Arc<str>)> {
    let mut words = message.split_ascii_whitespace();
    let asking = match words.next()? {
        "MOVED" => false,
        "ASK" => true,
        _ => return None,
    };
    let slot = words
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|&slot| slot < SLOTS)?;
    let target = words.next()?;
    Some((
        slot,
        asking,
        if target.starts_with(':') {
            let (host, _) = origin.rsplit_once(':')?;
            format!("{host}{target}").into()
        } else {
            target.into()
        },
    ))
}

fn parse_slots(reply: Value, origin: &str) -> Result<Vec<SlotRange>, BackendError> {
    fn invalid() -> BackendError {
        BackendError::new("invalid Redis CLUSTER SLOTS response")
    }
    let Value::Array(ranges) = reply else {
        return Err(invalid());
    };
    if ranges.len() > usize::from(SLOTS) {
        return Err(invalid());
    }
    let mut parsed = Vec::with_capacity(ranges.len());
    for range in ranges {
        let Value::Array(fields) = range else {
            return Err(invalid());
        };
        let [
            Value::Integer(start),
            Value::Integer(end),
            Value::Array(primary),
            ..,
        ] = fields.as_slice()
        else {
            return Err(invalid());
        };
        if *start < 0 || *end < *start || *end >= i64::from(SLOTS) {
            return Err(invalid());
        }
        let [host, Value::Integer(port), ..] = primary.as_slice() else {
            return Err(invalid());
        };
        let host = match host {
            Value::Bulk(host) | Value::Simple(host) if !host.is_empty() && host != b"?" => {
                std::str::from_utf8(host).map_err(|_| invalid())?
            }
            Value::Bulk(_) | Value::Simple(_) | Value::Nil => {
                endpoint(origin).ok_or_else(invalid)?.0
            }
            _ => return Err(invalid()),
        };
        let address = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        parsed.push((*start as u16..=*end as u16, address.into()));
    }
    Ok(parsed)
}

// go-redis v8 internal/hashtag/hashtag.go: Slot. Redis hash tags select the
// text between the first matching nonempty pair, then use CRC16-XMODEM.
fn hash_slot(key: &[u8]) -> u16 {
    let key = key
        .iter()
        .position(|&byte| byte == b'{')
        .and_then(|start| {
            let rest = &key[start + 1..];
            let end = rest.iter().position(|&byte| byte == b'}')?;
            (end > 0).then(|| &rest[..end])
        })
        .unwrap_or(key);
    let mut crc: u16 = 0;
    for &byte in key {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc & 0x8000 != 0 { 0x1021 } else { 0 };
        }
    }
    crc % SLOTS
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn redis_slot_and_redirect() {
        assert_eq!(hash_slot(b"123456789"), 12739);
        assert_eq!(hash_slot(b"one{same}"), hash_slot(b"two{same}"));
        assert_ne!(hash_slot(b"one{}{same}"), hash_slot(b"two{}{same}"));
        assert_eq!(
            redirect("MOVED 7 :1234", "[::1]:8900"),
            Some((7, false, "[::1]:1234".into()))
        );
        assert_eq!(
            redirect("ASK 42 127.0.0.1:9001", "127.0.0.1:8900"),
            Some((42, true, "127.0.0.1:9001".into()))
        );
    }

    #[test]
    fn redis_slot_index_preserves_ranges_fallback_and_redirects() {
        let mut routes = Routes::new(vec![
            (64..=100, "original-first:1".into()),
            (0..=10, "first-slot:1".into()),
            (30..=61, "middle:1".into()),
        ])
        .unwrap();
        routes.moved.insert(31, "moved:1".into());
        for (slot, owner) in [
            (None, "original-first:1"),
            (Some(0), "first-slot:1"),
            (Some(10), "first-slot:1"),
            (Some(11), "original-first:1"),
            (Some(30), "middle:1"),
            (Some(31), "moved:1"),
            (Some(62), "original-first:1"),
            (Some(100), "original-first:1"),
        ] {
            assert_eq!(routes.address(slot).map(|addr| addr.as_ref()), Some(owner));
        }
        assert!(Routes::new(vec![(0..=3, "a:1".into()), (3..=6, "b:1".into())]).is_err());
    }

    #[tokio::test]
    async fn cluster_follows_ask_once_and_remembers_moved() {
        let seed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let seed_addr = seed.local_addr().unwrap();
        let target_addr = target.local_addr().unwrap();
        let slot = hash_slot(b"k");
        let slots = format!(
            "*1\r\n*3\r\n:0\r\n:16383\r\n*3\r\n$9\r\n127.0.0.1\r\n:{}\r\n$4\r\nseed\r\n",
            seed_addr.port()
        );
        let ask = format!("-ASK {slot} {target_addr}\r\n");
        let moved = format!("-MOVED {slot} {target_addr}\r\n");
        let seed_task = tokio::spawn(async move {
            let (mut client, _) = seed.accept().await.unwrap();
            let get: &[u8] = b"*2\r\n$3\r\nget\r\n$1\r\nk\r\n";
            let topology: &[u8] = b"*2\r\n$7\r\ncluster\r\n$5\r\nslots\r\n";
            for (command, response) in [
                (topology, slots.as_bytes()),
                (b"*1\r\n$4\r\nping\r\n", b"+PONG\r\n"),
                (get, ask.as_bytes()),
                (topology, slots.as_bytes()),
                (get, moved.as_bytes()),
                (topology, slots.as_bytes()),
            ] {
                let mut bytes = vec![0; command.len()];
                client.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, command);
                client.write_all(response).await.unwrap();
            }
        });
        let target_task = tokio::spawn(async move {
            let (mut client, _) = target.accept().await.unwrap();
            let get: &[u8] = b"*2\r\n$3\r\nget\r\n$1\r\nk\r\n";
            for (command, response) in [
                (b"*1\r\n$6\r\nasking\r\n".as_slice(), b"+OK\r\n".as_slice()),
                (get, b"$3\r\nask\r\n"),
                (get, b"$5\r\nmoved\r\n"),
                (get, b"$6\r\ndirect\r\n"),
            ] {
                let mut bytes = vec![0; command.len()];
                client.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, command);
                client.write_all(response).await.unwrap();
            }
        });
        let client = Client::cluster(vec![seed_addr.to_string()], String::new());
        client.ping().await.unwrap();
        for expected in [b"ask".as_slice(), b"moved", b"direct"] {
            assert_eq!(
                client.command(&[b"get", b"k"], Some(b"k")).await.unwrap(),
                Value::Bulk(expected.to_vec())
            );
        }
        seed_task.await.unwrap();
        target_task.await.unwrap();
    }

    #[tokio::test]
    async fn cluster_recovers_when_dead_primary_cannot_redirect() {
        let seed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let old = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let new = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let seed_addr = seed.local_addr().unwrap();
        let topology =
            |port| format!("*1\r\n*3\r\n:0\r\n:16383\r\n*2\r\n$9\r\n127.0.0.1\r\n:{port}\r\n");
        let before = topology(old.local_addr().unwrap().port());
        let after = topology(new.local_addr().unwrap().port());
        drop(old);
        let seeds = tokio::spawn(async move {
            let (mut socket, _) = seed.accept().await.unwrap();
            let command = b"*2\r\n$7\r\ncluster\r\n$5\r\nslots\r\n";
            for reply in [before, after] {
                let mut bytes = [0; 28];
                socket
                    .read_exact(&mut bytes[..command.len()])
                    .await
                    .unwrap();
                assert_eq!(&bytes[..command.len()], command);
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let primary = tokio::spawn(async move {
            let (mut socket, _) = new.accept().await.unwrap();
            let mut bytes = [0; 20];
            let command = b"*2\r\n$3\r\nget\r\n$1\r\nk\r\n";
            socket
                .read_exact(&mut bytes[..command.len()])
                .await
                .unwrap();
            assert_eq!(&bytes[..command.len()], command);
            socket.write_all(b"$2\r\nok\r\n").await.unwrap();
        });
        let client = Client::cluster(vec![seed_addr.to_string()], String::new());
        let Mode::Cluster {
            seeds: addresses,
            routes,
        } = &client.mode
        else {
            unreachable!()
        };
        client.refresh_routes(addresses, routes).await.unwrap();
        let result = client.command(&[b"get", b"k"], Some(b"k")).await;
        assert_eq!(result.unwrap(), Value::Bulk(b"ok".to_vec()));
        seeds.await.unwrap();
        primary.await.unwrap();
    }

    #[tokio::test]
    async fn obsolete_redis_nodes_do_not_keep_all_their_sockets_open() {
        let client = Client::cluster(Vec::new(), String::new());
        let mut peers = Vec::new();
        for _ in 0..=MAX_IDLE_CONNECTIONS {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = Arc::<str>::from(listener.local_addr().unwrap().to_string());
            let reply = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 14];
                socket.read_exact(&mut bytes).await.unwrap();
                socket.write_all(b"+PONG\r\n").await.unwrap();
                socket
            };
            let (pong, peer) = tokio::join!(client.send(&address, &[b"ping"], false), reply);
            assert_eq!(pong.unwrap(), Value::Simple(b"PONG".to_vec()));
            peers.push((address, peer));
        }
        let (_, mut closed) = {
            let idle = client.idle.lock().unwrap();
            let idle = idle.as_ref().unwrap();
            assert_eq!(idle.len(), MAX_IDLE_CONNECTIONS);
            peers
                .into_iter()
                .find(|(address, _)| !idle.contains_key(address))
                .unwrap()
        };
        assert_eq!(closed.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn closing_redis_prevents_returning_a_socket_to_the_idle_pool() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let client =
            Client::standalone(listener.local_addr().unwrap().to_string(), String::new(), 0);
        let peer = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut command = [0; 14];
            socket.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"*1\r\n$4\r\nping\r\n");
            client.close();
            socket.write_all(b"+PONG\r\n").await.unwrap();
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        };
        let (pong, ()) = tokio::join!(client.ping(), peer);
        assert!(pong.is_ok());
        assert!(client.ping().await.is_err());
        assert!(client.idle.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn redis_topology_refresh_has_one_budget_across_candidates() {
        let stalled = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let healthy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let seeds = [
            Arc::<str>::from(stalled.local_addr().unwrap().to_string()),
            Arc::<str>::from(healthy.local_addr().unwrap().to_string()),
        ];
        let client = Client::cluster(Vec::new(), String::new());
        let routes = Mutex::new(Routes::default());
        let peer = async {
            let (mut socket, _) = stalled.accept().await.unwrap();
            let mut bytes = [0; 28];
            socket.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"*2\r\n$7\r\ncluster\r\n$5\r\nslots\r\n");
            tokio::time::pause();
            tokio::time::advance(BACKEND_TIMEOUT).await;
            socket
        };
        let (result, _peer) = tokio::join!(client.refresh_routes(&seeds, &routes), peer);
        assert_eq!(
            result,
            Err(BackendError::new(
                "Redis cluster topology refresh timed out"
            ))
        );
        assert!(routes.lock().unwrap().ranges.is_empty());
    }
}
