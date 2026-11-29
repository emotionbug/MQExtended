use std::collections::{BTreeSet, HashMap, hash_map::Entry};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mqx_auth::external::Verdict;
use sha1::{Digest, Sha1};
use tokio::{task::JoinHandle, time::Instant};

use super::log;

const MAX_ENTRIES: usize = 65_536;

type Key = [u8; 20];

pub(super) fn now() -> u64 {
    wall_time().as_secs()
}

pub(super) fn wall_time() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

// cache.c: a verdict lives through its whole expiry second. Convert the
// wall-clock deadline to an interval measured from the check's start.
pub(super) fn acl_reuse(ttl: Duration, started: Duration) -> Duration {
    if ttl.is_zero() {
        return Duration::ZERO;
    }
    ttl.saturating_add(Duration::from_nanos(
        1_000_000_000 - u64::from(started.subsec_nanos()),
    ))
}

pub(crate) fn c_string(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())]
}

// cache.c: hexify, auth_cache. Use the raw digest as the key; only encode
// it as uppercase hex when it is printed.
pub(super) fn key<const N: usize>(parts: [&[u8]; N]) -> Key {
    let mut sha = Sha1::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize().into()
}

pub(super) struct Hex<'a>(pub(super) &'a Key);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

const RAND_MAX: u32 = i32::MAX as u32;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Lifetime {
    pub(super) seconds: i64,
    pub(super) jitter: i64,
}

impl Lifetime {
    pub(super) fn duration(&self) -> Duration {
        if self.seconds <= 0 || self.jitter <= 0 {
            return self.at(0);
        }
        let mut bytes = [0; 4];
        // Uniform integer over the range of POSIX rand(). The wider
        // arithmetic below keeps C's truncation without signed overflow.
        let rand = if getrandom::fill(&mut bytes).is_ok() {
            u32::from_ne_bytes(bytes) & RAND_MAX
        } else {
            RAND_MAX / 2 + 1
        };
        self.at(rand)
    }

    // cache.c: auth_cache and acl_cache sample the jitter on insertion.
    fn at(&self, rand: u32) -> Duration {
        if self.seconds <= 0 {
            return Duration::ZERO;
        }
        let mut seconds = i128::from(self.seconds);
        if self.jitter > 0 {
            let jitter = i128::from(self.jitter);
            seconds += i128::from(rand) * (2 * jitter) / i128::from(RAND_MAX) - jitter;
        }
        Duration::from_secs(seconds.max(0) as u64)
    }
}

pub(super) struct AuthCache {
    records: Arc<Mutex<Records>>,
    clock: Instant,
    phase: Duration,
    sweeper: Option<JoinHandle<()>>,
}

impl Default for AuthCache {
    fn default() -> Self {
        Self {
            records: Arc::default(),
            clock: Instant::now(),
            phase: Duration::from_nanos(u64::from(wall_time().subsec_nanos())),
            sweeper: None,
        }
    }
}

impl Drop for AuthCache {
    fn drop(&mut self) {
        if let Some(task) = &self.sweeper {
            task.abort();
        }
    }
}

#[derive(Default)]
struct Records {
    entries: HashMap<Key, (Verdict, u64)>,
    expiries: BTreeSet<(u64, Key)>,
}

impl Records {
    fn prune(&mut self, now: u64) {
        while self
            .expiries
            .first()
            .is_some_and(|(expiry, _)| *expiry < now)
        {
            let (_, key) = self.expiries.pop_first().expect("an expired entry");
            self.entries.remove(&key);
            log(format_args!(" Cleanup [<redacted>]"));
        }
        if self.entries.capacity() > (4 * self.entries.len()).max(256) {
            self.entries.shrink_to(2 * self.entries.len());
        }
    }
}

impl AuthCache {
    pub(super) fn new(enabled: bool) -> Self {
        let mut cache = Self::default();
        if enabled {
            let records = Arc::downgrade(&cache.records);
            let (clock, phase) = (cache.clock, cache.phase);
            let period = Duration::from_secs(30);
            let mut sweep = tokio::time::interval_at(clock + period, period);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            cache.sweeper = Some(tokio::spawn(async move {
                loop {
                    sweep.tick().await;
                    let Some(records) = records.upgrade() else {
                        break;
                    };
                    records
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .prune((clock.elapsed() + phase).as_secs());
                }
            }));
        }
        cache
    }

    // cache.c: auth_cache_q measures whole seconds. Keep that granularity
    // without letting NTP steps extend all verdicts or expire them at once.
    pub(super) fn elapsed(&self) -> Duration {
        self.clock.elapsed() + self.phase
    }

    pub(super) fn query(&self, key: Key, username: &str) -> Option<Verdict> {
        self.query_at(key, username, self.elapsed().as_secs())
    }

    fn query_at(&self, key: Key, username: &str, now: u64) -> Option<Verdict> {
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let &(verdict, expiry) = records.entries.get(&key)?;
        // cache.c: auth_cache_q expires after, not on, the expiry second.
        if now > expiry {
            log(format_args!(" Expired [<redacted>] for ({username})"));
            records.entries.remove(&key);
            records.expiries.remove(&(expiry, key));
            None
        } else {
            // MOSQ_ERR_UNKNOWN is both stored and the miss sentinel.
            (verdict != Verdict::Error).then_some(verdict)
        }
    }

    pub(super) fn insert(&self, key: Key, username: &str, verdict: Verdict, ttl: u64) {
        self.insert_at(key, username, verdict, self.elapsed().as_secs(), ttl);
    }

    fn insert_at(&self, key: Key, username: &str, verdict: Verdict, now: u64, ttl: u64) {
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Records { entries, expiries } = &mut *records;
        // cache.c: auth_cache updates an existing decision, not its expiry.
        match entries.entry(key) {
            Entry::Occupied(mut entry) => {
                if now > entry.get().1 {
                    log(format_args!(" Expired [<redacted>] for ({username})"));
                    let (_, expiry) = entry.remove();
                    expiries.remove(&(expiry, key));
                } else {
                    entry.get_mut().0 = verdict;
                }
            }
            Entry::Vacant(entry) => {
                let expiry = now.saturating_add(ttl);
                entry.insert((verdict, expiry));
                expiries.insert((expiry, key));
                log(format_args!(" Cached  [<redacted>] for ({username})"));
            }
        }
        // The sweeper expires unrelated keys; a credential check must not
        // walk a backlog of expired entries while holding the cache lock.
        if records.entries.len() > MAX_ENTRIES
            && let Some((_, victim)) = records.expiries.pop_first()
        {
            records.entries.remove(&victim);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_is_integer_and_nonpositive_lifetime_disables_insert() {
        let ttl = Lifetime {
            seconds: 10,
            jitter: 3,
        };
        for (random, seconds) in [
            (0, 7),
            (RAND_MAX / 2, 9),
            (RAND_MAX / 2 + 1, 10),
            (RAND_MAX, 13),
        ] {
            assert_eq!(ttl.at(random).as_secs(), seconds);
        }
        assert!(
            Lifetime {
                seconds: 3,
                jitter: 3
            }
            .at(0)
            .is_zero()
        );
        assert!(
            Lifetime {
                seconds: 0,
                jitter: 3
            }
            .at(RAND_MAX)
            .is_zero()
        );
        assert_eq!(
            Lifetime {
                seconds: 3,
                jitter: -7
            }
            .at(RAND_MAX)
            .as_secs(),
            3
        );
    }

    #[test]
    fn cache_defer_expiry_and_unknown_sentinel() {
        let cache = AuthCache::default();
        let key = key([b"a:b"]);
        assert_eq!(
            Hex(&key).to_string(),
            "DCEA6D9CCD3D20BA1549F6D9B5DDE60742158882"
        );
        cache.insert_at(key, "a", Verdict::Error, 100, 10);
        assert_eq!(cache.query_at(key, "a", 105), None);
        cache.insert_at(key, "a", Verdict::Defer, 105, 10);
        assert_eq!(cache.query_at(key, "a", 110), Some(Verdict::Defer));
        assert_eq!(cache.query_at(key, "a", 111), None);
    }

    #[test]
    fn cache_cleans_expired_records_without_removing_live_ones() {
        let cache = AuthCache::default();
        let queried = key([b"queried"]);
        let swept = key([b"swept"]);
        let replaced = key([b"replaced"]);
        let live = key([b"live"]);
        for key in [queried, swept, replaced] {
            cache.insert_at(key, "a", Verdict::Allow, 100, 10);
        }
        cache.insert_at(live, "a", Verdict::Allow, 110, 1);
        assert_eq!(cache.query_at(swept, "a", 110), Some(Verdict::Allow));
        assert_eq!(cache.query_at(queried, "a", 111), None);

        cache.insert_at(replaced, "a", Verdict::Defer, 111, 10);
        // A write touches its own record, leaving the unrelated idle key
        // for the sweeper. Both indexes must still agree.
        let mut records = cache.records.lock().unwrap();
        assert_eq!(
            records.expiries,
            BTreeSet::from([(110, swept), (111, live)])
        );
        assert_eq!(records.entries.len(), 2);
        records.prune(111);
        assert_eq!(records.entries.len(), 1);
        assert_eq!(records.entries.get(&live), Some(&(Verdict::Allow, 111)));
        assert_eq!(records.expiries, BTreeSet::from([(111, live)]));
    }

    #[tokio::test(start_paused = true)]
    async fn auth_cache_ages_with_elapsed_time_and_releases_idle_capacity() {
        let cache = AuthCache::new(true);
        let key = key([b"credential"]);
        cache.insert(key, "a", Verdict::Allow, 1);
        assert_eq!(cache.query(key, "a"), Some(Verdict::Allow));
        {
            let mut state = cache.records.lock().unwrap();
            state.entries.reserve(16_384);
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::task::yield_now().await;
        let state = cache.records.lock().unwrap();
        assert!(state.entries.is_empty());
        assert!(state.entries.capacity() <= 256);
        drop(state);
        assert_eq!(cache.query(key, "a"), None);
    }

    #[test]
    fn auth_cache_evicts_oldest_verdict_when_full() {
        let cache = AuthCache::default();
        let key_for = |n: usize| {
            let mut key = [0; 20];
            key[..8].copy_from_slice(&(n as u64).to_be_bytes());
            key
        };
        {
            let mut records = cache.records.lock().unwrap();
            for n in 0..MAX_ENTRIES {
                let key = key_for(n);
                let expiry = 1000 + n as u64;
                records.entries.insert(key, (Verdict::Allow, expiry));
                records.expiries.insert((expiry, key));
            }
        }
        cache.insert_at(key_for(MAX_ENTRIES), "new", Verdict::Allow, 999, 100_000);
        assert_eq!(cache.query_at(key_for(0), "old", 999), None);
        assert_eq!(
            cache.query_at(key_for(MAX_ENTRIES), "new", 999),
            Some(Verdict::Allow)
        );
    }
}
