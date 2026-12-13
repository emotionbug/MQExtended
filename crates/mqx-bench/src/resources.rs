//! Process counters for the brokers started by `compare`, never the load generator.
use serde::Serialize;

use crate::LoadResult;

#[derive(Debug, Clone, Serialize)]
pub struct Resources {
    pub idle_rss_bytes: Option<u64>,
    pub connected_rss_bytes: Option<u64>,
    pub rss_bytes_per_connection: Option<f64>,
    pub cpu_seconds: Option<f64>,
    pub cpu_seconds_per_million_publishes: Option<f64>,
    pub write_bytes: Option<u64>,
    pub write_bytes_per_publish: Option<f64>,
}

#[derive(Default)]
pub(crate) struct Sample {
    rss: Option<u64>,
    cpu_seconds: Option<f64>,
    writes: Option<u64>,
}

#[cfg(target_os = "linux")]
fn counter(data: &str, name: &str) -> Option<u64> {
    data.lines()
        .find_map(|line| line.strip_prefix(name))?
        .split_ascii_whitespace()
        .next()?
        .parse()
        .ok()
}

#[cfg(target_os = "linux")]
fn ticks(stat: &str) -> Option<u64> {
    // comm may contain both spaces and parentheses. After it, state is field 3.
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace();
    let user = fields.nth(14 - 3)?.parse::<u64>().ok()?;
    user.checked_add(fields.next()?.parse().ok()?)
}

impl Sample {
    #[cfg(target_os = "linux")]
    pub(crate) fn read(pids: impl Iterator<Item = u32> + Clone) -> Self {
        use nix::unistd::{SysconfVar, sysconf};
        use std::fs::read_to_string;

        // A missing counter on even one broker makes that total unknown, not zero.
        let sum = |file: &str, parse: fn(&str) -> Option<u64>| {
            pids.clone().try_fold(0u64, |total, pid| {
                let data = read_to_string(format!("/proc/{pid}/{file}")).ok()?;
                total.checked_add(parse(&data)?)
            })
        };
        let hz = sysconf(SysconfVar::CLK_TCK)
            .ok()
            .flatten()
            .filter(|&n| n > 0);
        Self {
            rss: sum("smaps_rollup", |data| counter(data, "Rss:"))
                .and_then(|kb| kb.checked_mul(1024)),
            cpu_seconds: sum("stat", ticks)
                .zip(hz)
                .map(|(n, hz)| n as f64 / hz as f64),
            writes: sum("io", |data| counter(data, "write_bytes:")),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn read(_: impl Iterator<Item = u32>) -> Self {
        Self::default()
    }
}

impl Resources {
    pub(crate) fn measure(idle: Sample, ready: Sample, end: Sample, result: &LoadResult) -> Self {
        let cpu_seconds = end.cpu_seconds.zip(ready.cpu_seconds).map(|(b, a)| b - a);
        let write_bytes = end
            .writes
            .zip(ready.writes)
            .and_then(|(b, a)| b.checked_sub(a));
        let per_publish = |n: f64| (result.published != 0).then(|| n / result.published as f64);
        Self {
            idle_rss_bytes: idle.rss,
            connected_rss_bytes: ready.rss,
            rss_bytes_per_connection: ready
                .rss
                .zip(idle.rss)
                .map(|(b, a)| (b as f64 - a as f64) / result.connections as f64),
            cpu_seconds,
            cpu_seconds_per_million_publishes: cpu_seconds.and_then(|s| per_publish(s * 1e6)),
            write_bytes,
            write_bytes_per_publish: write_bytes.and_then(|n| per_publish(n as f64)),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn process_names_and_cancelled_io_do_not_shift_the_counters() {
        assert_eq!(
            ticks("1 (a ) b) S 1 2 3 4 5 6 7 8 9 10 50 25 900"),
            Some(75)
        );
        assert_eq!(
            counter("cancelled_write_bytes: 10\nwrite_bytes: 20", "write_bytes:"),
            Some(20)
        );
        assert_eq!(counter("Pss: 20 kB", "Rss:"), None);
    }
}
