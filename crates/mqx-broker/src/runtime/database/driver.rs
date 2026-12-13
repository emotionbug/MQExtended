//! Only fixed SQL goes through this adapter. MQTT payloads and identifiers
//! are always bound values. One session owns a transaction through its commit.
use super::{ClusterError, Error, ResultDb, SharedDatabaseConfig, TIMEOUT, settings::Settings};
use mysql_async::{Conn, OptsBuilder, prelude::Queryable};
use oracle::sql_type::{Blob, ToSql as OracleParam};
use std::{
    future::poll_fn,
    io::{self, Write},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{Interval, MissedTickBehavior},
};
use tokio_postgres::{
    AsyncMessage,
    types::{IsNull, ToSql, Type, to_sql_checked},
};

pub(super) enum Driver {
    Postgres(tokio_postgres::Client),
    Mysql(Box<Conn>),
    Oracle(Arc<oracle::Connection>),
}

pub(super) enum Wake {
    Listen(Arc<Notify>, JoinHandle<Result<(), tokio_postgres::Error>>),
    Poll(Interval),
}
impl Wake {
    fn poll() -> Self {
        let mut t = tokio::time::interval(Duration::from_millis(25));
        t.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self::Poll(t)
    }
    pub(super) async fn next(&mut self) -> ResultDb<()> {
        match self {
            Self::Listen(wake, task) => tokio::select! {
                _=wake.notified()=>Ok(()),
                ended=task=> { ended??; Err(Error::Fenced) },
            },
            Self::Poll(t) => {
                t.tick().await;
                Ok(())
            }
        }
    }
}
impl Drop for Wake {
    fn drop(&mut self) {
        if let Self::Listen(_, task) = self {
            task.abort();
        }
    }
}

// Bind the existing shared buffer directly into the PostgreSQL wire buffer.
// MySQL takes ownership of its parameters; OCI streams a borrowed slice.
#[derive(Debug)]
pub(super) struct Payload(pub(super) bytes::Bytes);

impl ToSql for Payload {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut bytes::BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        ToSql::to_sql(&self.0.as_ref(), ty, out)
    }
    fn accepts(ty: &Type) -> bool {
        <&[u8] as ToSql>::accepts(ty)
    }
    to_sql_checked!();
}

pub(super) enum Param {
    Int(i64),
    Token([u8; 16]),
    Data(Option<Vec<u8>>),
    Payload(Payload),
    Key(Option<[u8; 32]>),
    Text(String),
    Label(&'static str),
}
impl Param {
    fn postgres(&self) -> &(dyn ToSql + Sync) {
        match self {
            Self::Int(n) => n,
            Self::Token(bytes) => bytes,
            Self::Data(bytes) => bytes,
            Self::Payload(bytes) => bytes,
            Self::Key(key) => key,
            Self::Text(text) => text,
            Self::Label(label) => label,
        }
    }
    fn mysql(self) -> mysql_async::Value {
        match self {
            Self::Int(n) => n.into(),
            Self::Token(bytes) => bytes.to_vec().into(),
            Self::Data(bytes) => bytes.into(),
            Self::Payload(Payload(bytes)) => Vec::<u8>::from(bytes).into(),
            Self::Key(key) => key.map(|k| k.to_vec()).into(),
            Self::Text(text) => text.into(),
            Self::Label(label) => label.into(),
        }
    }
}

pub(super) enum Row {
    Postgres(tokio_postgres::Row),
    Mysql(mysql_async::Row),
    Oracle(oracle::Row),
}
impl Row {
    pub(super) fn number(&self, n: usize) -> ResultDb<i64> {
        match self {
            Self::Postgres(row) => Ok(row.try_get(n)?),
            Self::Mysql(row) => row.get_opt(n).and_then(Result::ok).ok_or(Error::BadRow),
            Self::Oracle(row) => Ok(row.get(n)?),
        }
    }
    pub(super) fn text(&mut self, n: usize) -> ResultDb<String> {
        match self {
            Self::Postgres(row) => Ok(row.try_get(n)?),
            Self::Mysql(row) => row.take_opt(n).and_then(Result::ok).ok_or(Error::BadRow),
            Self::Oracle(row) => Ok(row.get(n)?),
        }
    }
    pub(super) fn data(&mut self, n: usize) -> ResultDb<Vec<u8>> {
        self.bytes(n)?.ok_or(Error::BadRow)
    }
    pub(super) fn key(&mut self, n: usize) -> ResultDb<[u8; 32]> {
        self.data(n)?.try_into().map_err(|_| Error::BadRow)
    }
    pub(super) fn bytes(&mut self, n: usize) -> ResultDb<Option<Vec<u8>>> {
        match self {
            Self::Postgres(row) => Ok(row.try_get(n)?),
            Self::Mysql(row) => row.take_opt(n).and_then(Result::ok).ok_or(Error::BadRow),
            Self::Oracle(row) => Ok(row.get(n)?),
        }
    }
}

fn check_oracle_version(server: oracle::Version) -> ResultDb<()> {
    if server.major() < 19 {
        return Err(ClusterError::InvalidConfig(format!(
            "Oracle Database 19c or newer is required; connected to {server}"
        ))
        .into());
    }
    Ok(())
}

impl Driver {
    pub(super) async fn connect(
        db: SharedDatabaseConfig,
        settings: Settings,
        journal: bool,
    ) -> ResultDb<(Self, Wake)> {
        match settings {
            Settings::Postgres(mut config, tls) => {
                if db.auth != super::Authentication::Password {
                    let [tokio_postgres::config::Host::Tcp(host)] = config.get_hosts() else {
                        unreachable!("validated AWS endpoint")
                    };
                    let port = config.get_ports().first().copied().unwrap_or(5432);
                    if let Some(password) =
                        db.password(host, port, config.get_user().unwrap()).await?
                    {
                        config.password(password);
                    }
                }
                let (client, mut conn) = config.connect(tls).await?;
                let notify = Arc::new(Notify::new());
                let wake = notify.clone();
                let local = db.node_id.to_string();
                let reader = tokio::spawn(async move {
                    while let Some(message) = poll_fn(|cx| conn.poll_message(cx)).await {
                        if let AsyncMessage::Notification(n) = message?
                            && n.payload() != local
                        {
                            wake.notify_one();
                        }
                    }
                    Ok(())
                });
                let wake = Wake::Listen(notify, reader);
                client.batch_execute("SET synchronous_commit=on; SET statement_timeout='4s'; SET idle_in_transaction_session_timeout='4s'").await?;
                if journal {
                    // The append plan is independent of payload and lane. Avoid
                    // replanning the array bind and compress large batches with
                    // LZ4 where available. Respect explicit operator settings.
                    client
                        .batch_execute(
                            "LISTEN mqextended_changed;
                         SELECT set_config(s.name, pref.value, false)
                         FROM pg_catalog.pg_settings s
                         JOIN (VALUES ('plan_cache_mode','force_generic_plan'),
                                      ('default_toast_compression','lz4')) pref(name,value)
                           ON s.name=pref.name
                         WHERE s.source='default' AND pref.value=ANY(s.enumvals)",
                        )
                        .await?;
                    client
                        .query_one(
                            "SELECT set_config('mqx.node_id', $1, false)",
                            &[&db.node_id.to_string()],
                        )
                        .await?;
                }
                Ok((Self::Postgres(client), wake))
            }
            Settings::Mysql(mut opts) => {
                if let Some(password) = db
                    .password(opts.ip_or_hostname(), opts.tcp_port(), opts.user().unwrap())
                    .await?
                {
                    opts = OptsBuilder::from_opts(opts).pass(Some(password)).into();
                }
                let mut conn = Conn::new(opts).await?;
                conn.query_drop("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    .await?;
                conn.query_drop("SET SESSION time_zone='+00:00'").await?;
                conn.query_drop("SET SESSION innodb_lock_wait_timeout=3")
                    .await?;
                Ok((Self::Mysql(Box::new(conn)), Wake::poll()))
            }
            Settings::Oracle {
                user,
                password,
                address,
            } => {
                let password = db
                    .password("", 0, &user)
                    .await?
                    .or(password)
                    .ok_or_else(|| {
                        ClusterError::InvalidConfig(
                            "Oracle requires a password or Secrets Manager".into(),
                        )
                    })?;
                let conn = tokio::task::spawn_blocking(move || {
                    let conn = oracle::Connection::connect(user, password, address)?;
                    conn.set_call_timeout(Some(TIMEOUT))?;
                    // Check the server, not the locally installed OCI library.
                    // This connection runs the schema check before any DDL.
                    if journal {
                        check_oracle_version(conn.server_version()?.0)?;
                    }
                    Ok::<_, Error>(conn)
                })
                .await??;
                Ok((Self::Oracle(Arc::new(conn)), Wake::poll()))
            }
        }
    }

    pub(super) async fn apply_migration(&mut self, sql: &'static str) -> ResultDb<()> {
        match self {
            Self::Postgres(c) => c.batch_execute(sql).await?,
            Self::Mysql(c) => c.query_drop(sql).await?,
            Self::Oracle(c) => {
                let c = c.clone();
                tokio::task::spawn_blocking(move || {
                    // SQL*Plus uses a slash to submit the PL/SQL block. OCI takes the block itself.
                    c.execute(sql.trim_end().trim_end_matches('/'), &[])
                        .map(|_| ())
                })
                .await??;
            }
        }
        Ok(())
    }
    // Joining and projecting share a cursor lock. A large routing index
    // must not trip the normal four-second query timeout on a live peer.
    pub(super) async fn recovery_timeout(&mut self) -> ResultDb<()> {
        if let Self::Postgres(c) = self {
            c.batch_execute("SET LOCAL statement_timeout='300s'; SET LOCAL idle_in_transaction_session_timeout='300s'").await?;
        }
        Ok(())
    }

    pub(super) async fn begin(&mut self) -> ResultDb<()> {
        match self {
            Self::Postgres(c) => {
                c.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")
                    .await?
            }
            Self::Mysql(c) => c.query_drop("START TRANSACTION").await?,
            // Oracle starts the transaction implicitly on DML or SELECT FOR UPDATE.
            Self::Oracle(_) => (),
        }
        Ok(())
    }
    pub(super) async fn flush_oracle(&mut self) -> ResultDb<()> {
        if matches!(self, Self::Oracle(_)) {
            self.finish(true).await?;
        }
        Ok(())
    }
    pub(super) async fn finish(&mut self, commit: bool) -> ResultDb<()> {
        let statement = if commit { "COMMIT" } else { "ROLLBACK" };
        match self {
            Self::Postgres(c) => c.batch_execute(statement).await?,
            Self::Mysql(c) => c.query_drop(statement).await?,
            Self::Oracle(c) => {
                let c = c.clone();
                tokio::task::spawn_blocking(move || if commit { c.commit() } else { c.rollback() })
                    .await??;
            }
        }
        Ok(())
    }

    // Expand common identifiers, database time expressions and bind markers.
    fn sql(&self, text: &str) -> String {
        let (prefix, now, expires, sample, marker) = match self {
            Self::Postgres(_) => (
                "mqextended.",
                "clock_timestamp()",
                "clock_timestamp()+interval '6 seconds'",
                "sample",
                '$',
            ),
            Self::Mysql(_) => (
                "mqextended_",
                "CURRENT_TIMESTAMP(6)",
                "CURRENT_TIMESTAMP(6)+INTERVAL 6 SECOND",
                "node_sample",
                '?',
            ),
            Self::Oracle(_) => (
                "mqextended_",
                "SYSTIMESTAMP",
                "SYSTIMESTAMP+INTERVAL '6' SECOND",
                "node_sample",
                ':',
            ),
        };
        let mut result = String::with_capacity(text.len() + 48);
        let mut position = 0;
        let mut text = text;
        while let Some(index) = text.find(['?', '{']) {
            result.push_str(&text[..index]);
            text = &text[index..];
            if let Some(rest) = text.strip_prefix("{db}") {
                result.push_str(prefix);
                text = rest;
            } else if let Some(rest) = text.strip_prefix("{now}") {
                result.push_str(now);
                text = rest;
            } else if let Some(rest) = text.strip_prefix("{expires}") {
                result.push_str(expires);
                text = rest;
            } else if let Some(rest) = text.strip_prefix("{sample}") {
                result.push_str(sample);
                text = rest;
            } else if let Some(rest) = text.strip_prefix('?') {
                result.push(marker);
                if marker != '?' {
                    position += 1;
                    std::fmt::Write::write_fmt(&mut result, format_args!("{position}")).unwrap();
                }
                text = rest;
            } else {
                unreachable!("unknown database statement fragment");
            }
        }
        result.push_str(text);
        result
    }
    pub(super) async fn query(&mut self, stmt: &str, bind: Vec<Param>) -> ResultDb<Vec<Row>> {
        let sql = self.sql(stmt);
        match self {
            Self::Postgres(c) => {
                let args: Vec<_> = bind.iter().map(Param::postgres).collect();
                Ok(c.query(&sql, &args)
                    .await?
                    .into_iter()
                    .map(Row::Postgres)
                    .collect())
            }
            Self::Mysql(c) => {
                let args: Vec<_> = bind.into_iter().map(Param::mysql).collect();
                Ok(c.exec_map(sql, args, Row::Mysql).await?)
            }
            Self::Oracle(c) => {
                oracle_call(c.clone(), sql, bind, |c, sql, params| {
                    c.query(sql, params)?.map(|r| Ok(Row::Oracle(r?))).collect()
                })
                .await
            }
        }
    }
    pub(super) async fn one(&mut self, stmt: &str, bind: Vec<Param>) -> ResultDb<Row> {
        let mut rows = self.query(stmt, bind).await?;
        if rows.len() != 1 {
            return Err(Error::BadRow);
        }
        Ok(rows.pop().unwrap())
    }
    pub(super) async fn exec(&mut self, stmt: &str, bind: Vec<Param>) -> ResultDb<u64> {
        let sql = self.sql(stmt);
        match self {
            Self::Postgres(c) => {
                let args: Vec<_> = bind.iter().map(Param::postgres).collect();
                Ok(c.execute(&sql, &args).await?)
            }
            Self::Mysql(c) => {
                let args: Vec<_> = bind.into_iter().map(Param::mysql).collect();
                c.exec_drop(sql, args).await?;
                Ok(c.affected_rows())
            }
            Self::Oracle(c) => {
                oracle_call(c.clone(), sql, bind, |c, sql, p| {
                    Ok(c.execute(sql, p)?.row_count()?)
                })
                .await
            }
        }
    }
}

// OCI is blocking. Never hold the MQTT runtime thread while waiting on it.
async fn oracle_call<T: Send + 'static>(
    connection: Arc<oracle::Connection>,
    sql: String,
    bind: Vec<Param>,
    call: impl FnOnce(&oracle::Connection, &str, &[&dyn OracleParam]) -> ResultDb<T> + Send + 'static,
) -> ResultDb<T> {
    tokio::task::spawn_blocking(move || {
        let blob = |bytes: &[u8]| -> ResultDb<Blob> {
            let mut lob = Blob::new(&connection)?;
            lob.write_all(bytes)
                .map_err(|err| ClusterError::Io(io::Error::other(err)))?;
            Ok(lob)
        };
        let mut args: Vec<Box<dyn OracleParam>> = Vec::with_capacity(bind.len());
        for value in bind {
            args.push(match value {
                Param::Int(n) => Box::new(n),
                Param::Token(t) => Box::new(t.to_vec()),
                Param::Key(key) => Box::new(key.map(|k| k.to_vec())),
                Param::Label(value) => Box::new(value),
                Param::Text(value) => {
                    let mut lob = oracle::sql_type::Clob::new(&connection)?;
                    lob.write_all(value.as_bytes())
                        .map_err(|err| ClusterError::Io(io::Error::other(err)))?;
                    Box::new(lob)
                }
                Param::Data(None) => Box::new(None::<Blob>),
                Param::Data(Some(bytes)) => Box::new(blob(&bytes)?),
                Param::Payload(Payload(bytes)) => Box::new(blob(&bytes)?),
            });
        }
        let params: Vec<_> = args.iter().map(Box::as_ref).collect();
        call(&connection, &sql, &params)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::check_oracle_version;
    use oracle::Version;

    #[test]
    fn oracle_server_cutoff_includes_the_first_19c_release_and_later_updates() {
        let error = check_oracle_version(Version::new(18, 14, 0, 0, 0)).unwrap_err();
        assert!(error.to_string().contains("Oracle Database 19c"));
        assert!(error.to_string().contains("18.14"));
        for (major, minor) in [(19, 0), (19, 3), (19, 25), (21, 0), (23, 0)] {
            check_oracle_version(Version::new(major, minor, 0, 0, 0)).unwrap();
        }
    }
}
