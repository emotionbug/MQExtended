//! go-auth caches; memory ACL reuse is owned by the broker.

use std::{
    collections::{BTreeSet, HashMap},
    fmt::{self, Write as _},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use base64::prelude::*;
use sha2::{Digest, Sha256};
use tokio::{task::JoinHandle, time::Instant};

use crate::net::resp::Value;

use super::{
    backend::{BackendError, Level, Log, Options},
    exact_true, parse_int_error,
    redis::Client,
    spaces_true,
};

const MAX_MEMORY_ENTRIES: usize = 65_536;

pub(super) enum Cache {
    Disabled,
    Memory {
        settings: Settings,
        records: Arc<Mutex<Memory>>,
        sweeper: JoinHandle<()>,
    },
    Redis {
        settings: Settings,
        client: Client,
        ready: AtomicBool,
    },
}

impl Drop for Cache {
    fn drop(&mut self) {
        if let Self::Memory { sweeper, .. } = self {
            sweeper.abort();
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Settings {
    auth: Lifetime,
    acl: Lifetime,
    refresh: bool,
}

#[derive(Clone, Copy)]
struct Lifetime {
    nanos: i64,
    jitter: u64,
}

impl Lifetime {
    fn new(seconds: i64, jitter: i64) -> Self {
        Self {
            nanos: seconds.saturating_mul(1_000_000_000),
            jitter: u64::try_from(jitter.saturating_mul(1_000_000_000)).unwrap_or_default(),
        }
    }

    // cache/cache.go: expirationWithJitter; upper bound is exclusive.
    fn jittered(self) -> i64 {
        if self.jitter == 0 {
            return self.nanos;
        }
        let range = self.jitter * 2;
        let threshold = range.wrapping_neg() % range;
        let mut bytes = [0; 8];
        let sample = loop {
            if getrandom::fill(&mut bytes).is_err() {
                return self.nanos.max(0);
            }
            let value = u64::from_ne_bytes(bytes);
            if value >= threshold {
                break value % range;
            }
        };
        let result = i128::from(self.nanos) + i128::from(sample) - i128::from(self.jitter);
        result.clamp(0, i128::from(i64::MAX)) as i64
    }
}

impl Cache {
    // go-auth.go: setCache; cache/cache.go: goStore.Connect, redisStore.Connect.
    pub(super) async fn new(options: &Options, log: &Log) -> Self {
        if !spaces_true(options, "cache") {
            log.info(format_args!("No cache set."));
            return Self::Disabled;
        }
        log.info(format_args!("redisCache activated"));
        let auth = lifetime(options, "auth", log);
        let acl = lifetime(options, "acl", log);
        let settings = Settings {
            auth,
            acl,
            refresh: exact_true(options, "cache_refresh"),
        };
        let reset = exact_true(options, "cache_reset");
        if options.get("cache_type").is_none_or(|kind| kind != "redis") {
            log.info(format_args!("started go-cache"));
            if reset {
                log.info(format_args!("flushed go-cache"));
            }
            let records = Arc::new(Mutex::<Memory>::default());
            let weak = Arc::downgrade(&records);
            let period = Duration::from_secs(30);
            let mut sweep = tokio::time::interval_at(Instant::now() + period, period);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let sweeper = tokio::spawn(async move {
                loop {
                    sweep.tick().await;
                    let Some(records) = weak.upgrade() else { break };
                    records
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .prune(Instant::now());
                }
            });
            return Self::Memory {
                settings,
                records,
                sweeper,
            };
        }
        let password = options.get("cache_password").cloned().unwrap_or_default();
        let client = if exact_true(options, "cache_mode") {
            let Some(addresses) = options
                .get("redis_cluster_addresses")
                .filter(|addresses| !addresses.is_empty())
            else {
                log.error(format_args!(
                    "cache Redis cluster addresses missing, defaulting to no cache."
                ));
                return Self::Disabled;
            };
            Client::cluster(
                addresses
                    .split(',')
                    .map(|address| address.trim().to_owned())
                    .collect(),
                password,
            )
        } else {
            let host = options
                .get("cache_host")
                .map_or("localhost", String::as_str);
            let port = options.get("cache_port").map_or("6379", String::as_str);
            let db = options.get("cache_db").map_or(3, |value| {
                value.parse::<i32>().map_or_else(|err| {
                    let err = parse_int_error(&err);
                    log.warn(format_args!("couldn't parse cache db (err: strconv.ParseInt: parsing {value:?}: {err}), defaulting to 3"));
                    3
                }, i64::from)
            });
            Client::standalone(format!("{host}:{port}"), password, db)
        };
        let ready = match client.ping().await {
            Ok(()) => {
                log.info(format_args!("started redis cache"));
                if reset {
                    let _ = client.command(&[b"flushdb"], None).await;
                    log.info(format_args!("flushed redis cache"));
                }
                true
            }
            Err(err) => {
                log.error(format_args!("couldn't start redis. error: {err}"));
                log.info(format_args!("using no cache until Redis is reachable"));
                false
            }
        };
        Self::Redis {
            settings,
            client,
            ready: AtomicBool::new(ready),
        }
    }

    pub(super) fn auth_record(&self, username: &str, password: &[u8], log: &Log) -> Option<Record> {
        let settings = match self {
            Self::Memory { settings, .. } | Self::Redis { settings, .. } => settings,
            Self::Disabled => return None,
        };
        if settings.auth.nanos < 0 {
            return None;
        }
        log.debug(format_args!("checking auth cache for {username}"));
        Some(Record::auth(username, password))
    }

    pub(super) fn acl_record(
        &self,
        username: &str,
        topic: &str,
        client_id: &str,
        access: i32,
        log: &Log,
    ) -> Option<Record> {
        if matches!(self, Self::Disabled) {
            return None;
        }
        if matches!(self, Self::Redis { settings, .. } if settings.acl.nanos < 0) {
            return None;
        }
        log.debug(format_args!("checking acl cache for {username}"));
        // Memory ACL is cached by the broker. Keep the record only to print
        // the same trace when debugging a fresh external check.
        if matches!(self, Self::Redis { .. }) || log.enabled(Level::Debug) {
            let record = Record::acl(username, topic, client_id, access);
            if matches!(self, Self::Memory { .. }) {
                record.log(log);
            }
            Some(record)
        } else {
            None
        }
    }

    pub(super) async fn get_auth(&self, record: &Record, log: &Log) -> Option<bool> {
        record.log(log);
        match self {
            Self::Memory {
                settings, records, ..
            } => records.lock().unwrap_or_else(|err| err.into_inner()).get(
                &record.key,
                settings.refresh,
                Instant::now(),
            ),
            Self::Redis {
                settings,
                client,
                ready,
            } => get_redis(client, record, settings.auth, settings.refresh, ready, log).await,
            Self::Disabled => None,
        }
    }

    pub(super) async fn get_acl(&self, record: &Record, log: &Log) -> Option<bool> {
        let Self::Redis {
            settings,
            client,
            ready,
        } = self
        else {
            return None;
        };
        record.log(log);
        get_redis(client, record, settings.acl, settings.refresh, ready, log).await
    }

    pub(super) async fn put_auth(
        &self,
        record: Record,
        allowed: bool,
        log: &Log,
    ) -> Result<(), BackendError> {
        record.log(log);
        match self {
            Self::Memory {
                settings, records, ..
            } => {
                let ttl = settings.auth.jittered();
                records.lock().unwrap_or_else(|err| err.into_inner()).put(
                    &record.key,
                    allowed,
                    ttl,
                    Instant::now(),
                );
                Ok(())
            }
            Self::Redis {
                settings,
                client,
                ready,
            } if ready.load(Ordering::Relaxed) => {
                put_redis(client, &record, allowed, settings.auth.jittered()).await
            }
            _ => Ok(()),
        }
    }

    pub(super) async fn put_acl(
        &self,
        record: &Record,
        allowed: bool,
        log: &Log,
    ) -> Result<(), BackendError> {
        record.log(log);
        match self {
            Self::Redis {
                settings,
                client,
                ready,
            } if ready.load(Ordering::Relaxed) => {
                put_redis(client, record, allowed, settings.acl.jittered()).await
            }
            _ => Ok(()),
        }
    }

    pub(super) fn acl_reuse(&self) -> Duration {
        match self {
            Self::Memory { settings, .. } => {
                Duration::from_nanos(settings.acl.jittered().max(0) as u64)
            }
            _ => Duration::ZERO,
        }
    }

    // cache/cache.go: redisStore.Close; the Go memory store has no cleanup.
    pub(super) fn close(&self) {
        if let Self::Redis { client, .. } = self {
            client.close();
        }
    }
}

// go-auth.go: setCache reads both signed values and clamps jitter to the TTL.
fn lifetime(options: &Options, kind: &str, log: &Log) -> Lifetime {
    let parse = |setting, camel_case, default| {
        options.get(&format!("{kind}_{setting}_seconds")).map_or(default, |value| {
            value.parse::<i64>().unwrap_or_else(|err| {
                let err = parse_int_error(&err);
                log.warn(format_args!("couldn't parse {kind}{camel_case}Seconds (err: strconv.ParseInt: parsing {value:?}: {err}), defaulting to {default}"));
                default
            })
        })
    };
    let seconds = parse("cache", "Cache", 30);
    let jitter = parse("jitter", "Jitter", 0);
    if jitter > seconds {
        log.warn(format_args!(
            "{kind}JitterSeconds is larger than {kind}CacheSeconds, defaulting to {seconds}"
        ));
    }
    Lifetime::new(seconds, jitter.min(seconds))
}

// cache/cache.go: toAuthRecord, toACLRecord use hash.Sum(...) on an empty
// SHA-1 state. Preserve byte-for-byte keys for compatibility with go-auth.
const EMPTY_SHA1: [u8; 20] = [
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
    0xaf, 0xd8, 0x07, 0x09,
];

pub(super) struct Record {
    bytes: Vec<u8>,
    key: String,
}

impl Record {
    fn auth(username: &str, password: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(6 + username.len() + password.len() + EMPTY_SHA1.len());
        bytes.extend_from_slice(b"auth-");
        bytes.extend_from_slice(username.as_bytes());
        bytes.push(b'-');
        bytes.extend_from_slice(password);
        Self::from_prefix(bytes)
    }

    fn acl(username: &str, topic: &str, client_id: &str, access: i32) -> Self {
        let mut bytes = Vec::with_capacity(
            7 + username.len() + topic.len() + client_id.len() + 11 + EMPTY_SHA1.len(),
        );
        use std::io::Write as _;
        let _ = write!(bytes, "acl-{username}-{topic}-{client_id}-{access}");
        Self::from_prefix(bytes)
    }

    fn from_prefix(mut bytes: Vec<u8>) -> Self {
        bytes.extend_from_slice(&EMPTY_SHA1);
        let key = BASE64_STANDARD.encode(&bytes);
        Self { bytes, key }
    }

    fn log(&self, log: &Log) {
        struct GoSlice<'a>(&'a [u8]);
        impl fmt::Display for GoSlice<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_char('[')?;
                for (index, byte) in self.0.iter().enumerate() {
                    if index != 0 {
                        f.write_char(' ')?;
                    }
                    write!(f, "{byte}")?;
                }
                f.write_char(']')
            }
        }
        log.debug(format_args!("to auth record: {}\n", GoSlice(&self.bytes)));
    }
}

// cache/cache.go: redisStore.getAndRefresh and checkRecord. Any read error
// (including EXPIRE after a hit) is treated as a miss.
async fn get_redis(
    client: &Client,
    record: &Record,
    ttl: Lifetime,
    refresh: bool,
    ready: &AtomicBool,
    log: &Log,
) -> Option<bool> {
    let key = record.key.as_bytes();
    let result = async {
        let allowed = match client.command(&[b"get", key], Some(key)).await? {
            Value::Bulk(value) => value == b"true",
            Value::Nil => {
                ready.store(true, Ordering::Relaxed);
                return Err(BackendError::new("redis: nil"));
            }
            _ => return Err(BackendError::new("invalid Redis GET response")),
        };
        ready.store(true, Ordering::Relaxed);
        if refresh {
            let seconds = if ttl.nanos == 0 {
                60
            } else {
                ttl.nanos / 1_000_000_000
            }
            .to_string();
            if !matches!(
                client
                    .command(&[b"expire", key, seconds.as_bytes()], Some(key))
                    .await?,
                Value::Integer(_)
            ) {
                return Err(BackendError::new("invalid Redis EXPIRE response"));
            }
        }
        Ok(allowed)
    }
    .await;
    match result {
        Ok(allowed) => Some(allowed),
        Err(err) => {
            log.debug(format_args!("set cache error: {err}"));
            None
        }
    }
}

// cache/cache.go: redisStore.set uses EX/PX for positive durations. Use the
// memory store's 60-second default for zero to avoid ever creating a Redis key
// with no expiry (including a TTL jitter sample which clamps to zero).
async fn put_redis(
    client: &Client,
    record: &Record,
    allowed: bool,
    ns: i64,
) -> Result<(), BackendError> {
    let key = record.key.as_bytes();
    let value: &[u8] = if allowed { b"true" } else { b"false" };
    let ns = if ns == 0 { 60_000_000_000 } else { ns };
    let reply = if ns > 0 {
        let (unit, amount): (&[u8], _) = if ns % 1_000_000_000 == 0 {
            (b"ex", ns / 1_000_000_000)
        } else {
            (b"px", (ns / 1_000_000).max(1))
        };
        client
            .command(
                &[b"set", key, value, unit, amount.to_string().as_bytes()],
                Some(key),
            )
            .await?
    } else {
        return Ok(());
    };
    match reply {
        Value::Simple(_) => Ok(()),
        _ => Err(BackendError::new("invalid Redis SET response")),
    }
}

#[derive(Default)]
pub(super) struct Memory {
    entries: HashMap<[u8; 32], Entry>,
    expiries: BTreeSet<(Instant, [u8; 32])>,
}

struct Entry {
    allowed: bool,
    ttl: Duration,
    deadline: Instant,
}

impl Memory {
    fn prune(&mut self, now: Instant) {
        while self
            .expiries
            .first()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            let (_, key) = self.expiries.pop_first().expect("an expired entry");
            self.entries.remove(&key);
        }
        if self.entries.capacity() > (4 * self.entries.len()).max(256) {
            self.entries.shrink_to(2 * self.entries.len());
        }
    }

    fn get(&mut self, key: &str, refresh: bool, now: Instant) -> Option<bool> {
        self.prune(now);
        // Preserve the reference's cache-key equality without retaining the
        // variable-length credential bytes in every cached verdict.
        let key = Sha256::digest(key.as_bytes()).into();
        let entry = self.entries.get(&key)?;
        let allowed = entry.allowed;
        // cache/cache.go: goStore.checkRecord; ttlcache extends by the
        // original jittered TTL (not the unjittered configuration value).
        if refresh {
            self.expiries.remove(&(entry.deadline, key));
            let deadline = now + entry.ttl;
            self.entries
                .get_mut(&key)
                .expect("the looked up entry")
                .deadline = deadline;
            self.expiries.insert((deadline, key));
        }
        Some(allowed)
    }

    fn put(&mut self, key: &str, allowed: bool, ns: i64, now: Instant) {
        self.prune(now);
        // ttlcache treats negatives as immortal. Skip such verdicts rather
        // than letting distinct credentials accumulate for the process lifetime.
        if ns < 0 {
            return;
        }
        let key = Sha256::digest(key.as_bytes()).into();
        if let Some(old) = self.entries.get(&key) {
            self.expiries.remove(&(old.deadline, key));
        } else if self.entries.len() == MAX_MEMORY_ENTRIES
            && let Some((_, victim)) = self.expiries.pop_first()
        {
            self.entries.remove(&victim);
        }
        // cache/cache.go: NewGoStore sets ttlcache's default to 60 seconds.
        let ttl = if ns == 0 {
            Duration::from_secs(60)
        } else {
            Duration::from_nanos(ns as u64)
        };
        let deadline = now + ttl;
        self.expiries.insert((deadline, key));
        self.entries.insert(
            key,
            Entry {
                allowed,
                ttl,
                deadline,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_append_the_empty_sha1_and_keep_delimiter_collisions() {
        assert_eq!(
            Record::auth("bob", b"pw").key,
            "YXV0aC1ib2ItcHfaOaPuXmtLDTJVv++VYBiQr9gHCQ=="
        );
        assert_eq!(
            Record::acl("bob", "a/b", "cid", 4).key,
            "YWNsLWJvYi1hL2ItY2lkLTTaOaPuXmtLDTJVv++VYBiQr9gHCQ=="
        );
        assert_eq!(Record::auth("a-b", b"c").key, Record::auth("a", b"b-c").key);
        assert_ne!(
            Record::acl("bob", "a/b", "cid", 1).key,
            Record::acl("bob", "a/b", "cid", 4).key
        );
    }

    #[tokio::test]
    async fn acl_ttl_defaults_jitter_clamp_and_disable() {
        let log = Log::new(Level::Panic, Box::new(std::io::sink()));
        let mut opts = Options::new();
        assert_eq!(Cache::new(&opts, &log).await.acl_reuse(), Duration::ZERO);
        opts.insert("cache".into(), " true ".into());
        opts.insert("auth_cache_seconds".into(), "invalid".into());
        assert_eq!(
            Cache::new(&opts, &log).await.acl_reuse(),
            Duration::from_secs(30)
        );
        opts.insert("acl_cache_seconds".into(), "2".into());
        opts.insert("acl_jitter_seconds".into(), "1000".into());
        let cache = Cache::new(&opts, &log).await;
        for _ in 0..50 {
            assert!(cache.acl_reuse() < Duration::from_secs(4));
        }
        opts.insert("acl_cache_seconds".into(), "-1".into());
        assert_eq!(Cache::new(&opts, &log).await.acl_reuse(), Duration::ZERO);
    }

    #[test]
    fn auth_cache_records_denials_refresh_and_use_go_zero_ttl() {
        let then = Instant::now();
        let seconds = |delta| then + Duration::from_secs(delta);
        let mut cache = Memory::default();
        cache.put("touch", false, 2_000_000_000, then);
        cache.put("no-touch", true, 2_000_000_000, then);
        cache.put("zero", true, 0, then);
        cache.put("negative", false, -1, then);
        assert_eq!(cache.get("touch", true, seconds(1)), Some(false));
        assert_eq!(cache.get("no-touch", false, seconds(1)), Some(true));
        assert_eq!(cache.get("touch", false, seconds(2)), Some(false));
        assert_eq!(cache.get("no-touch", false, seconds(2)), None);
        assert_eq!(cache.get("touch", false, seconds(3)), None);
        assert_eq!(cache.get("zero", false, seconds(59)), Some(true));
        assert_eq!(cache.get("zero", false, seconds(60)), None);
        assert_eq!(cache.get("negative", true, seconds(0)), None);
    }

    #[test]
    fn go_memory_cache_evicts_earliest_expiring_result_when_full() {
        let now = Instant::now();
        let mut cache = Memory::default();
        cache.put("old", true, 1_000_000_000, now);
        let later = now + Duration::from_secs(2);
        for n in 0..MAX_MEMORY_ENTRIES - 1 {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&(n as u64).to_be_bytes());
            cache.entries.insert(
                key,
                Entry {
                    allowed: false,
                    ttl: later - now,
                    deadline: later,
                },
            );
            cache.expiries.insert((later, key));
        }
        cache.put("new", true, 3_000_000_000, now);
        assert_eq!(cache.get("old", false, now), None);
        assert_eq!(cache.get("new", false, now), Some(true));
    }

    #[tokio::test]
    async fn redis_cache_recovers_after_startup_and_never_writes_a_zero_ttl() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let log = Log::new(Level::Panic, Box::new(std::io::sink()));
        let options = Options::from([
            ("cache".into(), "true".into()),
            ("cache_type".into(), "redis".into()),
            ("cache_host".into(), "127.0.0.1".into()),
            (
                "cache_port".into(),
                listener.local_addr().unwrap().port().to_string(),
            ),
            ("cache_db".into(), "0".into()),
            ("auth_cache_seconds".into(), "0".into()),
        ]);
        let key = Record::auth("user", b"pw").key;
        let get = format!("*2\r\n$3\r\nget\r\n${}\r\n{key}\r\n", key.len());
        let set = format!(
            "*5\r\n$3\r\nset\r\n${}\r\n{key}\r\n$4\r\ntrue\r\n$2\r\nex\r\n$2\r\n60\r\n",
            key.len()
        );
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for (command, reply) in [
                (
                    b"*1\r\n$4\r\nping\r\n".as_slice(),
                    b"-ERR unavailable\r\n".as_slice(),
                ),
                (get.as_bytes(), b"-ERR unavailable\r\n"),
                (get.as_bytes(), b"$-1\r\n"),
                (set.as_bytes(), b"+OK\r\n"),
                (get.as_bytes(), b"$4\r\ntrue\r\n"),
            ] {
                let mut received = vec![0; command.len()];
                socket.read_exact(&mut received).await.unwrap();
                assert_eq!(received, command);
                socket.write_all(reply).await.unwrap();
            }
        });
        let cache = Cache::new(&options, &log).await;
        for _ in 0..2 {
            let record = cache.auth_record("user", b"pw", &log).unwrap();
            assert_eq!(cache.get_auth(&record, &log).await, None);
            cache.put_auth(record, true, &log).await.unwrap();
        }
        let record = cache.auth_record("user", b"pw", &log).unwrap();
        assert_eq!(cache.get_auth(&record, &log).await, Some(true));
        peer.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn go_memory_cache_releases_expired_keys_without_new_queries() {
        let log = Log::new(Level::Panic, Box::new(std::io::sink()));
        let options = Options::from([
            ("cache".into(), "true".into()),
            ("auth_cache_seconds".into(), "1".into()),
        ]);
        let cache = Cache::new(&options, &log).await;
        let Cache::Memory { records, .. } = &cache else {
            panic!("expected memory cache")
        };
        cache
            .put_auth(Record::auth("alice", b"password"), true, &log)
            .await
            .unwrap();
        records.lock().unwrap().entries.reserve(16_384);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::task::yield_now().await;
        let entries = records.lock().unwrap();
        assert!(entries.entries.is_empty());
        assert!(entries.entries.capacity() <= 256);
    }

    #[test]
    fn very_long_go_cache_lifetimes_do_not_turn_negative() {
        let ten_years = 315_600_000;
        assert_eq!(
            Lifetime::new(ten_years, 0).jittered(),
            ten_years * 1_000_000_000
        );
        assert_eq!(Lifetime::new(i64::MAX, 0).jittered(), i64::MAX);
        assert_eq!(Lifetime::new(i64::MIN, 0).jittered(), i64::MIN);
    }
}
