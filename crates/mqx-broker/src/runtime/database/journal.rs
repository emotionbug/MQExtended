//! Parallel journal writers and the read barrier that closes their order.
//!
//! A writer locks just its lane before observing the high-water mark. Two
//! concurrent writers can see the same maximum: they use disjoint ranges of
//! the next round. A reader waits for writers already inside that step, then
//! samples all tails in one snapshot. Later writers must pick a higher round.
//! No write lock or database transaction survives into replay or socket I/O.
use super::{Data, Driver, Entry, Error, Int, ResultDb, Token, Worker, driver::Row};
use std::collections::VecDeque;
use tokio_postgres::{
    Client, Statement,
    types::{ToSql, Type},
};

pub(super) const MAX_ENTRIES: usize = 32;
pub(super) const PAGE: i64 = 64;
const INLINE_BYTES: i64 = 4 * 1024 * 1024;
const LANES: i64 = 64;
const WIDTH: i64 = MAX_ENTRIES as i64;
const ROUND: i64 = LANES * WIDTH;

// Positions are sparse. The counters distinguish unused addresses from a
// missing committed row even after the earlier journal has been pruned.
#[derive(Clone, Copy, Default)]
pub(super) struct Cut {
    pub(super) pos: i64,
    pub(super) written: i64,
}

// The worker sees every encoded entry once, in sealed order. Keep only
// totals for contiguous runs of *entries*, not payloads or one key per row.
// Pruning removes a prefix. Only a cut inside a run needs another range read.
#[derive(Default)]
pub(super) struct Usage {
    runs: VecDeque<Run>,
    sampled: i64,
    lag_boundary: Option<(i64, i64, u64)>,
}

struct Run {
    first: i64,
    last: i64,
    entries: u64,
    bytes: u64,
}

impl Usage {
    pub(super) fn record(&mut self, first: i64, count: usize, bytes: usize) {
        let last = first + (count as i64 - 1);
        if let Some(tail) = self.runs.back_mut()
            && tail.entries < 4096
            && tail.last > self.sampled
        {
            tail.last = last;
            tail.entries += count as u64;
            tail.bytes += bytes as u64;
            return;
        }
        // A stalled peer must not make the accounting itself unbounded.
        if self.runs.len() == 256 {
            let oldest = self.runs.pop_front().unwrap();
            let next = self.runs.front_mut().unwrap();
            next.first = oldest.first;
            next.entries += oldest.entries;
            next.bytes += oldest.bytes;
        }
        self.runs.push_back(Run {
            first,
            last,
            entries: count as u64,
            bytes: bytes as u64,
        });
    }

    // Also covers a restart between committing a checkpoint and draining
    // the last prune batches. Entries beyond the checkpoint go through replay.
    pub(super) async fn restore(
        &mut self,
        client: &mut Driver,
        first: i64,
        through: i64,
    ) -> ResultDb<()> {
        let size = match client {
            Driver::Postgres(_) => "COALESCE(SUM(octet_length(data)),0)::bigint",
            Driver::Mysql(_) => "CAST(COALESCE(SUM(OCTET_LENGTH(data)),0) AS SIGNED)",
            Driver::Oracle(_) => "COALESCE(SUM(DBMS_LOB.GETLENGTH(data)),0)",
        };
        let sql = format!(
            "SELECT COALESCE(MIN(pos),0),COUNT(*),{size} FROM {{db}}journal WHERE pos>=? AND pos<=?"
        );
        let row = client.one(&sql, vec![Int(first), Int(through)]).await?;
        let entries = row.number(1)? as u64;
        if entries != 0 {
            self.runs.push_front(Run {
                first: row.number(0)?,
                last: through,
                entries,
                bytes: row.number(2)? as u64,
            });
        }
        Ok(())
    }

    pub(super) async fn sample(&mut self, client: &mut Driver) -> ResultDb<(u64, u64, u64)> {
        let row = client
            .one(
                "SELECT COALESCE(j.oldest,0),COALESCE(p.slowest,0)
             FROM (SELECT MIN(pos) AS oldest FROM {db}journal) j
             CROSS JOIN (SELECT MIN(applied) AS slowest FROM {db}nodes) p",
                vec![],
            )
            .await?;
        let first = row.number(0)?;
        let slowest = row.number(1)?;
        while self
            .runs
            .front()
            .is_some_and(|run| first == 0 || run.last < first)
        {
            self.runs.pop_front();
        }
        if let Some(run) = self.runs.pop_front_if(|run| run.first < first) {
            self.restore(client, first, run.last).await?;
        }

        let (mut entries, mut bytes, mut lag) = (0, 0, 0);
        for run in &self.runs {
            entries += run.entries;
            bytes += run.bytes;
            if slowest < run.first {
                lag += run.entries;
            } else if slowest < run.last {
                // At most one run straddles the slowest lease. Positions
                // between the two bounds can have arbitrary holes.
                let n = match self.lag_boundary {
                    Some((at, end, n)) if at == slowest && end == run.last => n,
                    _ => client
                        .one(
                            "SELECT COUNT(*) FROM {db}journal WHERE pos>? AND pos<=?",
                            vec![Int(slowest), Int(run.last)],
                        )
                        .await?
                        .number(0)? as u64,
                };
                self.lag_boundary = Some((slowest, run.last, n));
                lag += n;
            }
        }
        // Heartbeat boundaries often coincide with the next prune watermark.
        self.sampled = self.runs.back().map_or(0, |run| run.last);
        Ok((entries, bytes, lag))
    }
}

impl Cut {
    pub(super) fn advance(&mut self, count: i64) -> ResultDb<i64> {
        let base = self.pos;
        self.pos = base.checked_add(count).ok_or(Error::BadRow)?;
        self.written += count;
        Ok(base)
    }
}

impl Row {
    // PostgreSQL exposes borrowed bytea, MySQL and Oracle own the buffer.
    pub(super) fn journal_entry(&mut self, column: usize) -> ResultDb<Option<(Entry, usize)>> {
        let owned;
        let data: Option<&[u8]> = match self {
            Self::Postgres(row) => row.try_get(column)?,
            _ => {
                owned = self.bytes(column)?;
                owned.as_deref()
            }
        };
        data.map(|data| Ok((rmp_serde::from_slice(data)?, data.len())))
            .transpose()
    }
}

impl Worker {
    fn lane(&self) -> i64 {
        self.id % LANES
    }

    // Called with the membership row locked. Lanes survive broker restarts
    // and ID reuse. IDs sharing a lane serialize rather than collide.
    pub(super) async fn register_lane(&mut self) -> ResultDb<Cut> {
        let tip = self.freeze().await?;
        let lane = self.lane();
        if self
            .client
            .one(
                "SELECT COUNT(*) FROM {db}journal_lanes WHERE lane=?",
                vec![Int(lane)],
            )
            .await?
            .number(0)?
            == 0
        {
            self.client
                .exec(
                    "INSERT INTO {db}journal_lanes (lane) VALUES (?)",
                    vec![Int(lane)],
                )
                .await?;
        }
        Ok(tip)
    }

    pub(super) async fn lock(&mut self) -> ResultDb<Cut> {
        self.client.begin().await?;
        self.client
            .one("SELECT pos FROM {db}head FOR UPDATE", vec![])
            .await?;
        self.freeze().await
    }

    async fn freeze(&mut self) -> ResultDb<Cut> {
        if let Driver::Postgres(client) = &self.client {
            client
                .batch_execute("LOCK TABLE mqextended.journal_lanes IN SHARE ROW EXCLUSIVE MODE")
                .await?;
        } else {
            self.client
                .query(
                    "SELECT lane FROM {db}journal_lanes ORDER BY lane FOR UPDATE",
                    vec![],
                )
                .await?;
        }
        self.tip().await
    }

    async fn postgres(&self) -> ResultDb<Option<(&Client, &PgQueries)>> {
        let Driver::Postgres(client) = &self.client else {
            return Ok(None);
        };
        let queries = self
            .pg_queries
            .get_or_try_init(|| PgQueries::prepare(client))
            .await?;
        Ok(Some((client, queries)))
    }

    async fn tip(&mut self) -> ResultDb<Cut> {
        if let Some((client, queries)) = self.postgres().await? {
            return Ok(queries.tip(client).await?);
        }
        let row = self
            .client
            .one(
                "SELECT MAX(pos),SUM(written) FROM (
                SELECT pos,written FROM {db}head UNION ALL SELECT pos,written FROM {db}journal_lanes
             ) tails",
                vec![],
            )
            .await?;
        Ok(Cut {
            pos: row.number(0)?,
            written: row.number(1)?,
        })
    }

    pub(super) async fn sealed(&mut self) -> ResultDb<Cut> {
        // Polls and coalesced notifications often have nothing new. An unlocked
        // maximum can prove that, but must never authorize a replay.
        let tip = self.tip().await?;
        if tip.pos == self.applied {
            return Ok(tip);
        }
        self.seal_changed().await
    }

    async fn seal_changed(&mut self) -> ResultDb<Cut> {
        if let Some((client, queries)) = self.postgres().await? {
            return Ok(queries.cut(client, false).await?);
        }
        self.client.begin().await?;
        // Pin membership before scanning lanes: a reader that waited on a
        // registration must include its new lane, even on a statement-snapshot DB.
        let (membership, barrier) = match self.client {
            Driver::Mysql(_) => (
                "SELECT pos FROM {db}head LOCK IN SHARE MODE",
                "SELECT lane FROM {db}journal_lanes ORDER BY lane LOCK IN SHARE MODE",
            ),
            Driver::Oracle(_) => (
                "SELECT pos FROM {db}head FOR UPDATE",
                "SELECT lane FROM {db}journal_lanes ORDER BY lane FOR UPDATE",
            ),
            Driver::Postgres(_) => unreachable!(),
        };
        self.client.one(membership, vec![]).await?;
        self.client.query(barrier, vec![]).await?;
        let cut = self.tip().await?;
        self.client.finish(false).await?;
        Ok(cut)
    }

    pub(super) async fn peer_page(
        &mut self,
        end: i64,
        base: i64,
        last: i64,
        expected: i64,
    ) -> ResultDb<Vec<Row>> {
        // Preserve the full position page for gap detection. A small page
        // gets a larger per-entry allowance; a lone entry needs no second read.
        let inline = if expected == 1 {
            i64::MAX
        } else {
            INLINE_BYTES / expected
        };
        if let Some((client, queries)) = self.postgres().await? {
            let rows = client
                .query(&queries.page, &[&self.applied, &end, &base, &last, &inline])
                .await?;
            return Ok(rows.into_iter().map(Row::Postgres).collect());
        }
        let (sql, args) = if matches!(self.client, Driver::Oracle(_)) {
            // Keep BLOBs out of CASE expressions on 19c. Page the PK before
            // the lookup so a skipped BLOB never removes its position.
            ("SELECT p.pos,j.data FROM (
                SELECT pos FROM {db}journal WHERE pos>? AND pos<=? AND (pos<=? OR pos>?)
                ORDER BY pos FETCH FIRST 64 ROWS ONLY
             ) p LEFT JOIN {db}journal j ON j.pos=p.pos AND DBMS_LOB.GETLENGTH(j.data)<=? ORDER BY p.pos",
             vec![Int(self.applied), Int(end), Int(base), Int(last), Int(inline)])
        } else {
            (
                "SELECT pos,CASE WHEN OCTET_LENGTH(data)<=? THEN data END AS body FROM {db}journal
             WHERE pos>? AND pos<=? AND (pos<=? OR pos>?) ORDER BY pos LIMIT 64",
                vec![
                    Int(inline),
                    Int(self.applied),
                    Int(end),
                    Int(base),
                    Int(last),
                ],
            )
        };
        self.client.query(sql, args).await
    }

    // MySQL and Oracle must take the lane lock in a separate statement,
    // before the snapshot used to check the lease and choose a position.
    async fn reserve_lane(&mut self, lane: i64, count: i64) -> ResultDb<i64> {
        self.client.begin().await?;
        self.client
            .one(
                "SELECT pos FROM {db}journal_lanes WHERE lane=? FOR UPDATE",
                vec![Int(lane)],
            )
            .await?;
        let tip = self
            .client
            .query(
                "SELECT GREATEST(pos,(SELECT MAX(pos) FROM {db}journal_lanes)) FROM {db}head
             WHERE EXISTS (SELECT 1 FROM {db}nodes WHERE id=? AND token=? AND expires>{now})",
                vec![Int(self.id), Token(self.token)],
            )
            .await?;
        let pos = tip.first().ok_or(Error::Fenced)?.number(0)?;
        let base = (pos / ROUND + 1)
            .checked_mul(ROUND)
            .and_then(|round| round.checked_add(lane * WIDTH))
            .ok_or(Error::BadRow)?;
        let end = base.checked_add(count).ok_or(Error::BadRow)?;
        self.client
            .exec(
                "UPDATE {db}journal_lanes SET pos=?,written=written+? WHERE lane=?",
                vec![Int(end), Int(count), Int(lane)],
            )
            .await?;
        Ok(base)
    }

    pub(super) async fn write_batch(
        &mut self,
        encoded: Vec<Vec<u8>>,
        parallel: bool,
        coordinator: bool,
    ) -> ResultDb<Option<(i64, Cut)>> {
        let count = encoded.len() as i64;
        let (base, cut) = if parallel {
            let lane = self.lane();
            if let Some((client, queries)) = self.postgres().await? {
                return queries
                    .write(client, self.id, &self.token, lane, &encoded)
                    .await
                    .map(Some);
            }
            (self.reserve_lane(lane, count).await?, None)
        } else {
            let mut cut = self.lock().await?;
            if !self.check_owner(coordinator).await? {
                self.client.finish(false).await?;
                return Ok(None);
            }
            let base = cut.advance(count)?;
            self.client
                .exec(
                    "UPDATE {db}head SET pos=?,written=written+?",
                    vec![Int(cut.pos), Int(count)],
                )
                .await?;
            (base, Some(cut))
        };
        let rows = encoded
            .into_iter()
            .enumerate()
            .map(|(i, data)| [Int(base + i as i64 + 1), Data(Some(data))])
            .collect();
        self.client.insert_rows("journal (pos,data)", rows).await?;
        if let Driver::Postgres(client) = &self.client {
            client
                .batch_execute(
                    "SELECT pg_notify('mqextended_changed',current_setting('mqx.node_id'))",
                )
                .await?;
        }
        self.client.finish(true).await?;
        let cut = match cut {
            Some(cut) => cut,
            // Our commit necessarily advanced the tip; skip the idle poll.
            None => self.seal_changed().await?,
        };
        Ok(Some((base, cut)))
    }
}

// Prepared once on the journal connection, after the schema is installed.
pub(super) struct PgQueries {
    tip: Statement,
    page: Statement,
    lock_lane: Statement,
    append: Statement,
}

impl PgQueries {
    async fn prepare(client: &Client) -> Result<Self, tokio_postgres::Error> {
        let types = [
            Type::INT8,
            Type::BYTEA,
            Type::BYTEA_ARRAY,
            Type::INT8,
            Type::INT8,
            Type::INT8,
        ];
        let (tip, page, lock_lane, append) = tokio::try_join!(
            client.prepare("SELECT max(pos),sum(written)::bigint FROM (
                SELECT pos,written FROM mqextended.head UNION ALL SELECT pos,written FROM mqextended.journal_lanes
            ) AS tails"),
            client.prepare("SELECT pos,CASE WHEN octet_length(data)<=$5::bigint THEN data END AS body
                FROM mqextended.journal WHERE pos>$1 AND pos<=$2 AND (pos<=$3 OR pos>$4) ORDER BY pos LIMIT 64"),
            client.prepare("SELECT lane FROM mqextended.journal_lanes WHERE lane=$1 FOR UPDATE"),
            client.prepare_typed("WITH tip AS (
                SELECT greatest(pos, (SELECT max(pos) FROM mqextended.journal_lanes)) AS last_pos FROM mqextended.head
            ), advanced AS (
                UPDATE mqextended.journal_lanes SET pos=(last_pos / $5 + 1)*$5 + $4*$6 + cardinality($3),
                    written=written+cardinality($3) FROM tip
                WHERE lane=$4 AND EXISTS (SELECT 1 FROM mqextended.nodes WHERE id=$1 AND token=$2 AND expires>clock_timestamp())
                RETURNING pos-cardinality($3) AS base
            ), written AS (
                INSERT INTO mqextended.journal (pos,data)
                SELECT base+n,data FROM advanced,unnest($3) WITH ORDINALITY AS batch(data,n)
            ) SELECT base FROM advanced", &types),
        )?;
        Ok(Self {
            tip,
            page,
            lock_lane,
            append,
        })
    }

    async fn tip(&self, client: &Client) -> Result<Cut, tokio_postgres::Error> {
        let row = client.query_one(&self.tip, &[]).await?;
        Ok(Cut {
            pos: row.try_get(0)?,
            written: row.try_get(1)?,
        })
    }

    // SHARE readers can overlap each other. Wait for the writers, then
    // sample all lanes in a fresh READ COMMITTED statement.
    async fn cut(&self, client: &Client, notify: bool) -> Result<Cut, tokio_postgres::Error> {
        let finish = if notify {
            "COMMIT; SELECT pg_notify('mqextended_changed',current_setting('mqx.node_id'))"
        } else {
            "COMMIT"
        };
        let ((), cut, ()) = tokio::try_join!(biased;
            client.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED; LOCK TABLE mqextended.journal_lanes IN SHARE MODE"),
            self.tip(client),
            client.batch_execute(finish),
        )?;
        Ok(cut)
    }

    async fn write(
        &self,
        client: &Client,
        id: i64,
        token: &[u8; 16],
        lane: i64,
        encoded: &[Vec<u8>],
    ) -> ResultDb<(i64, Cut)> {
        let params: &[&(dyn ToSql + Sync)] = &[&id, token, &encoded, &lane, &ROUND, &WIDTH];
        let lane_param: &[&(dyn ToSql + Sync)] = &[&lane];
        // First-poll order matters. Acquire the reader barrier after COMMIT,
        // never by upgrading the writer's lock.
        let ((), _, row, (), cut) = tokio::try_join!(biased;
            client.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED; LOCK TABLE mqextended.journal_lanes IN ROW EXCLUSIVE MODE"),
            client.query_one(&self.lock_lane, lane_param),
            client.query_opt(&self.append, params),
            client.batch_execute("COMMIT"),
            self.cut(client, true),
        )?;
        Ok((row.ok_or(Error::Fenced)?.try_get(0)?, cut))
    }
}
