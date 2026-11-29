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
        match self {
            Self::Memory { settings, .. } if settings.auth.nanos >= 0 => {
                log.debug(format_args!("checking auth cache for {username}"));
                Some(Record::memory_auth(
                    username,
                    password,
                    log.enabled(Level::Debug),
                ))
            }
            Self::Redis { .. } => {
                log.debug(format_args!("checking auth cache for {username}"));
                Some(Record::auth(username, password))
            }
            _ => None,
        }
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
        log.debug(format_args!("checking acl cache for {username}"));
        // Memory ACL is cached by the broker. Keep the record only to print
        // the same trace when debugging a fresh external check.
        if matches!(self, Self::Redis { .. }) || log.enabled(Level::Debug) {
            let bytes = Record::acl_bytes(username, topic, client_id, access);
            if matches!(self, Self::Memory { .. }) {
                let record = Record::Trace(bytes);
                record.log(log);
                Some(record)
            } else {
                Some(Record::redis(bytes))
            }
        } else {
            None
        }
    }

    pub(super) async fn get_auth(&self, record: &Record, log: &Log) -> Option<bool> {
        record.log(log);
        match (self, record) {
            (
                Self::Memory {
                    settings, records, ..
                },
                Record::Memory { key, .. },
            ) => records.lock().unwrap_or_else(|err| err.into_inner()).get(
                key,
                settings.refresh,
                Instant::now(),
            ),
            (
                Self::Redis {
                    settings,
                    client,
                    ready,
                },
                Record::Redis { key, .. },
            ) => get_redis(client, key, settings.auth, settings.refresh, ready, log).await,
            _ => None,
        }
    }

    pub(super) async fn get_acl(&self, record: &Record, log: &Log) -> Option<bool> {
        let (
            Self::Redis {
                settings,
                client,
                ready,
            },
            Record::Redis { key, .. },
        ) = (self, record)
        else {
            return None;
        };
        record.log(log);
        get_redis(client, key, settings.acl, settings.refresh, ready, log).await
    }

    pub(super) async fn put_auth(
        &self,
        record: Record,
        allowed: bool,
        log: &Log,
    ) -> Result<(), BackendError> {
        record.log(log);
        match (self, record) {
            (
                Self::Memory {
                    settings, records, ..
                },
                Record::Memory { key, .. },
            ) => {
                let ttl = settings.auth.jittered();
                records.lock().unwrap_or_else(|err| err.into_inner()).put(
                    key,
                    allowed,
                    ttl,
                    Instant::now(),
                );
                Ok(())
            }
            (
                Self::Redis {
                    settings,
                    client,
                    ready,
                },
                Record::Redis { key, .. },
            ) if settings.auth.nanos >= 0 && ready.load(Ordering::Relaxed) => {
                put_redis(client, &key, allowed, settings.auth.jittered()).await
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
        match (self, record) {
            (
                Self::Redis {
                    settings,
                    client,
                    ready,
                },
                Record::Redis { key, .. },
            ) if settings.acl.nanos >= 0 && ready.load(Ordering::Relaxed) => {
                put_redis(client, key, allowed, settings.acl.jittered()).await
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

pub(super) enum Record {
    Memory {
        key: [u8; 32],
        trace: Option<Vec<u8>>,
    },
    Redis {
        bytes: Vec<u8>,
        key: String,
    },
    Trace(Vec<u8>),
}

impl Record {
    fn auth(username: &str, password: &[u8]) -> Self {
        Self::redis(Self::auth_parts(username, password).concat())
    }

    fn auth_parts<'a>(username: &'a str, password: &'a [u8]) -> [&'a [u8]; 5] {
        [b"auth-", username.as_bytes(), b"-", password, &EMPTY_SHA1]
    }

    fn memory_auth(username: &str, password: &[u8], trace: bool) -> Self {
        let parts = Self::auth_parts(username, password);
        // Base64 is injective, so hashing the raw bytes preserves the
        // reference's key equality without encoding or allocating them.
        let mut hash = Sha256::new();
        for part in parts {
            hash.update(part);
        }
        Self::Memory {
            key: hash.finalize().into(),
            trace: trace.then(|| parts.concat()),
        }
    }

    fn acl_bytes(username: &str, topic: &str, client_id: &str, access: i32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            7 + username.len() + topic.len() + client_id.len() + 11 + EMPTY_SHA1.len(),
        );
        use std::io::Write as _;
        let _ = write!(bytes, "acl-{username}-{topic}-{client_id}-{access}");
        bytes.extend_from_slice(&EMPTY_SHA1);
        bytes
    }

    fn redis(bytes: Vec<u8>) -> Self {
        let key = BASE64_STANDARD.encode(&bytes);
        Self::Redis { bytes, key }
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
        let bytes = match self {
            Self::Memory {
                trace: Some(bytes), ..
            }
            | Self::Redis { bytes, .. }
            | Self::Trace(bytes) => bytes,
            Self::Memory { trace: None, .. } => return,
        };
        log.debug(format_args!("to auth record: {}\n", GoSlice(bytes)));
    }
}

// cache/cache.go: redisStore.getAndRefresh and checkRecord. Any read error
// (including EXPIRE after a hit) is treated as a miss.
async fn get_redis(
    client: &Client,
    key: &str,
    ttl: Lifetime,
    refresh: bool,
    ready: &AtomicBool,
    log: &Log,
) -> Option<bool> {
    let key = key.as_bytes();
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
async fn put_redis(client: &Client, key: &str, allowed: bool, ns: i64) -> Result<(), BackendError> {
    let key = key.as_bytes();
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

    fn get(&mut self, key: &[u8; 32], refresh: bool, now: Instant) -> Option<bool> {
        let entry = self.entries.get_mut(key)?;
        if entry.deadline <= now {
            self.expiries.remove(&(entry.deadline, *key));
            self.entries.remove(key);
            return None;
        }
        let allowed = entry.allowed;
        // cache/cache.go: goStore.checkRecord; ttlcache extends by the
        // original jittered TTL (not the unjittered configuration value).
        if refresh {
            self.expiries.remove(&(entry.deadline, *key));
            entry.deadline = now + entry.ttl;
            self.expiries.insert((entry.deadline, *key));
        }
        Some(allowed)
    }

    fn put(&mut self, key: [u8; 32], allowed: bool, ns: i64, now: Instant) {
        // Expiry cleanup is driven by the sweeper and by per-key lookups.
        // At capacity, the earliest deadline always goes first (expired or not).
        // ttlcache treats negatives as immortal. Skip such verdicts rather
        // than letting distinct credentials accumulate for the process lifetime.
        if ns < 0 {
            return;
        }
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

    fn redis_key(record: Record) -> String {
        let Record::Redis { key, .. } = record else {
            panic!("expected Redis record");
        };
        key
    }

    fn acl_key(username: &str, topic: &str, client_id: &str, access: i32) -> String {
        redis_key(Record::redis(Record::acl_bytes(
            username, topic, client_id, access,
        )))
    }

    fn memory_key(username: &str, password: &[u8]) -> [u8; 32] {
        let Record::Memory { key, trace: None } = Record::memory_auth(username, password, false)
        else {
            panic!("expected memory record without trace bytes");
        };
        key
    }

    #[test]
    fn keys_append_the_empty_sha1_and_keep_delimiter_collisions() {
        assert_eq!(
            redis_key(Record::auth("bob", b"pw")),
            "YXV0aC1ib2ItcHfaOaPuXmtLDTJVv++VYBiQr9gHCQ=="
        );
        assert_eq!(
            acl_key("bob", "a/b", "cid", 4),
            "YWNsLWJvYi1hL2ItY2lkLTTaOaPuXmtLDTJVv++VYBiQr9gHCQ=="
        );
        assert_eq!(
            redis_key(Record::auth("a-b", b"c")),
            redis_key(Record::auth("a", b"b-c"))
        );
        assert_eq!(memory_key("a-b", b"c"), memory_key("a", b"b-c"));
        assert_ne!(memory_key("a", b"c"), memory_key("a", b"d"));
        assert_ne!(
            acl_key("bob", "a/b", "cid", 1),
            acl_key("bob", "a/b", "cid", 4)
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
        let [touch, no_touch, zero, negative] =
            ["touch", "no-touch", "zero", "negative"].map(|user| memory_key(user, b"pw"));
        cache.put(touch, false, 2_000_000_000, then);
        cache.put(no_touch, true, 2_000_000_000, then);
        cache.put(zero, true, 0, then);
        cache.put(negative, false, -1, then);
        assert_eq!(cache.get(&touch, true, seconds(1)), Some(false));
        assert_eq!(cache.get(&no_touch, false, seconds(1)), Some(true));
        assert_eq!(cache.get(&touch, false, seconds(2)), Some(false));
        assert_eq!(cache.get(&no_touch, false, seconds(2)), None);
        assert_eq!(cache.get(&touch, false, seconds(3)), None);
        assert_eq!(cache.get(&zero, false, seconds(59)), Some(true));
        assert_eq!(cache.get(&zero, false, seconds(60)), None);
        assert_eq!(cache.get(&negative, true, seconds(0)), None);
        assert!(cache.entries.is_empty());
        assert!(cache.expiries.is_empty());
    }

    #[test]
    fn go_memory_cache_evicts_earliest_expiring_result_when_full() {
        let now = Instant::now();
        let mut cache = Memory::default();
        let old = memory_key("old", b"pw");
        let new = memory_key("new", b"pw");
        cache.put(old, true, 1_000_000_000, now);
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
        cache.put(new, true, 3_000_000_000, now);
        assert_eq!(cache.get(&old, false, now), None);
        assert_eq!(cache.get(&new, false, now), Some(true));
        assert_eq!(cache.entries.len(), MAX_MEMORY_ENTRIES);
        assert_eq!(cache.expiries.len(), MAX_MEMORY_ENTRIES);
    }

    #[test]
    fn memory_lookup_and_insert_only_expire_their_own_key() {
        let start = Instant::now();
        let expiry = start + Duration::from_secs(1);
        let first = memory_key("first", b"pw");
        let idle = memory_key("idle", b"pw");
        let live = memory_key("live", b"pw");
        let mut cache = Memory::default();
        cache.put(first, true, 1_000_000_000, start);
        cache.put(idle, true, 1_000_000_000, start);
        cache.put(live, false, 2_000_000_000, expiry);
        assert_eq!(cache.get(&first, true, expiry), None);
        assert_eq!(cache.get(&live, false, expiry), Some(false));
        assert_eq!(cache.expiries.first(), Some(&(expiry, idle)));
        assert!(!cache.entries.contains_key(&first));
        cache.prune(expiry);
        assert!(!cache.entries.contains_key(&idle));
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.expiries.len(), 1);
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
        let key = redis_key(Record::auth("user", b"pw"));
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

    #[tokio::test]
    async fn negative_redis_ttls_read_existing_verdicts_without_writing() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let log = Log::new(Level::Panic, Box::new(std::io::sink()));
        let cache = Cache::Redis {
            settings: Settings {
                auth: Lifetime::new(-1, 0),
                acl: Lifetime::new(-2, 0),
                refresh: false,
            },
            client: Client::standalone(
                listener.local_addr().unwrap().to_string(),
                String::new(),
                0,
            ),
            ready: AtomicBool::new(true),
        };
        let keys = [
            redis_key(Record::auth("user", b"pw")),
            acl_key("user", "a", "cid", 1),
        ];
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for (key, reply) in keys.into_iter().zip([b"true\r\n".as_slice(), b"false\r\n"]) {
                let command = format!("*2\r\n$3\r\nget\r\n${}\r\n{key}\r\n", key.len());
                let mut received = vec![0; command.len()];
                socket.read_exact(&mut received).await.unwrap();
                assert_eq!(received, command.as_bytes());
                socket
                    .write_all(format!("${}\r\n", reply.len() - 2).as_bytes())
                    .await
                    .unwrap();
                socket.write_all(reply).await.unwrap();
            }
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        });
        let auth = cache.auth_record("user", b"pw", &log).unwrap();
        let acl = cache.acl_record("user", "a", "cid", 1, &log).unwrap();
        assert_eq!(cache.get_auth(&auth, &log).await, Some(true));
        cache.put_auth(auth, false, &log).await.unwrap();
        assert_eq!(cache.get_acl(&acl, &log).await, Some(false));
        cache.put_acl(&acl, true, &log).await.unwrap();
        cache.close();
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
        let record = cache.auth_record("alice", b"password", &log).unwrap();
        cache.put_auth(record, true, &log).await.unwrap();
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
