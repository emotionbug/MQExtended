use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use mysql_async::{
    Conn, DriverError, Error, Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, SslOpts, Value,
    prelude::Queryable,
};
use tokio::{net::lookup_host, sync::Mutex, time::timeout};

use super::sql::{self, Cells, Connector, option, require};
use crate::{
    backend::LoadError,
    backends::databases::mysql::{QueryConnection, identity},
    goauth::backend::{Backend, BackendError, Init, Log},
    net::BACKEND_TIMEOUT,
};

pub(super) struct Connection {
    live: Mutex<Arc<PoolState>>,
    ipv4: Option<bool>,
}

struct PoolState {
    pool: Pool,
    opts: Opts,
}

impl PoolState {
    fn new(opts: Opts) -> Self {
        let pool = Pool::new(opts.clone());
        Self { pool, opts }
    }
}

pub(crate) async fn create(init: Init<'_>) -> Result<Box<dyn Backend>, LoadError> {
    let db = connect(&init).await?;
    Ok(sql::backend(init, "Mysql", "mysql", db))
}

// mysql.go: NewMysql. Build the DSN from the separate network, address,
// credentials and TLS options, without falling back to a local socket for TCP.
pub(super) async fn connect(init: &Init<'_>) -> Result<Connection, LoadError> {
    init.log.set_level(init.log.level());
    let opts = init.options;
    let protocol = option(opts, "mysql_protocol", "tcp");
    let socket = option(opts, "mysql_socket", "");
    let mut required = vec![
        "mysql_dbname",
        "mysql_user",
        "mysql_password",
        "mysql_userquery",
    ];
    if protocol == "unix" {
        if opts.contains_key("mysql_socket") && socket.is_empty() {
            require(opts, "MySql backend error: missing options: ", required)?;
            return Err(LoadError::new(
                "MySql backend error: missing options:  mysql_socket",
            ));
        }
        required.push("mysql_socket");
    }
    let mode = option(opts, "mysql_sslmode", "false");
    let root = opts.get("mysql_sslrootcert").map(PathBuf::from);
    if mode == "custom" && root.is_none() {
        init.log.warn(format_args!("MySQL backend warning: TLS was disabled due to missing root certificate (mysql_sslrootcert)"));
    }
    require(opts, "MySql backend error: missing options: ", required)?;
    let tls = match mode {
        "1" | "true" | "TRUE" | "True" | "t" | "T" => Some(SslOpts::default()),
        "skip-verify" | "preferred" => Some(
            SslOpts::default()
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true),
        ),
        "" | "0" | "false" | "FALSE" | "False" | "f" | "F" => None,
        "custom" if root.is_some() => {
            let root = root.unwrap();
            let cert = opts.get("mysql_sslcert").map(PathBuf::from);
            let key = opts.get("mysql_sslkey").map(PathBuf::from);
            let log = init.log.clone();
            Some(
                tokio::task::spawn_blocking(move || custom_tls(root, cert, key, &log))
                    .await
                    .map_err(|err| LoadError::new(err.to_string()))??,
            )
        }
        mode => {
            return Err(LoadError::new(format!(
                "MySql backend error: couldn't open db: database connection error: invalid value / unknown config name: {mode}"
            )));
        }
    };
    let host = option(opts, "mysql_host", "localhost");
    let port = option(opts, "mysql_port", "3306");
    let mut builder = OptsBuilder::default()
        .ip_or_hostname(host.trim_start_matches('[').trim_end_matches(']'))
        .user(Some(opts["mysql_user"].as_str()))
        .pass(Some(opts["mysql_password"].as_str()))
        .db_name(Some(opts["mysql_dbname"].as_str()))
        .prefer_socket(false)
        .pool_opts(
            PoolOpts::default()
                .with_constraints(PoolConstraints::new(2, 100).expect("ordered bounds"))
                .with_reset_connection(false)
                .with_abs_conn_ttl(sql::lifetime(opts, "mysql_max_life_time")),
        );
    if protocol == "unix" {
        builder = builder.socket(Some(socket));
    }
    // mysql_async cannot disable mysql_native_password; secure_auth only
    // rejects mysql_old_password. Other schemes remain available either way.
    let pool = sql::ping("mysql", opts.get("mysql_connect_tries"), &init.log, || {
        open(
            builder.clone(),
            protocol,
            host,
            port,
            tls.clone(),
            mode == "preferred",
        )
    })
    .await
    .map_err(|err| LoadError::new(format!("MySql backend error: couldn't open db: {err}")))?;
    Ok(Connection {
        live: Mutex::new(Arc::new(pool)),
        ipv4: match protocol {
            "tcp4" => Some(true),
            "tcp6" => Some(false),
            _ => None,
        },
    })
}

fn custom_tls(
    root: PathBuf,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    log: &Log,
) -> Result<SslOpts, LoadError> {
    // mysql.go: NewMysql only loads a mutual TLS identity when both nonempty
    // paths are supplied; the custom CA replaces the system roots.
    let pem = std::fs::read(&root)
        .map_err(|err| LoadError::new(format!("Mysql read root CA error: {err}")))?;
    if openssl::x509::X509::stack_from_pem(&pem).map_or(true, |certs| certs.is_empty()) {
        return Err(LoadError::new(
            "Mysql failed to append root CA pem error: %!s(<nil>)",
        ));
    }
    let configured = cert.is_some() || key.is_some();
    let nonempty = |p: &Path| !p.as_os_str().is_empty();
    let identity = match (
        cert.as_deref().filter(|p| nonempty(p)),
        key.as_deref().filter(|p| nonempty(p)),
    ) {
        (Some(cert), Some(key)) => Some(identity(cert, key).ok_or_else(|| {
            LoadError::new("Mysql load key and cert error: invalid client certificate or key")
        })?),
        _ => {
            if configured {
                log.warn(format_args!("MySQL backend warning: mutual TLS was disabled due to missing client certificate (mysql_sslcert) or client key (mysql_sslkey)"));
            }
            None
        }
    };
    Ok(SslOpts::default()
        .with_disable_built_in_roots(true)
        .with_root_certs(vec![root.into()])
        .with_client_identity(identity))
}

async fn open(
    mut builder: OptsBuilder,
    protocol: &str,
    host: &str,
    port: &str,
    tls: Option<SslOpts>,
    preferred: bool,
) -> Result<PoolState, BackendError> {
    match protocol {
        "unix" => (),
        "" | "tcp" | "tcp4" | "tcp6" => {
            let port = port
                .parse::<u16>()
                .map_err(|err| BackendError::new(format!("invalid mysql port: {err}")))?;
            builder = builder.tcp_port(port);
            if matches!(protocol, "tcp4" | "tcp6") {
                let host = host.trim_start_matches('[').trim_end_matches(']');
                builder =
                    builder.resolved_ips(Some(resolve(host, port, protocol == "tcp4").await?));
            }
        }
        other => return Err(BackendError::new(format!("unknown network {other}"))),
    }
    let initial = PoolState::new(Opts::from(builder.clone().ssl_opts(tls)));
    match ping(&initial.pool).await {
        Ok(()) => Ok(initial),
        Err(Error::Driver(DriverError::NoClientSslFlagFromServer)) if preferred => {
            let fallback = PoolState::new(Opts::from(builder));
            ping(&fallback.pool).await.map_err(database_error)?;
            Ok(fallback)
        }
        Err(error) => Err(database_error(error)),
    }
}

async fn resolve(host: &str, port: u16, ipv4: bool) -> Result<Vec<IpAddr>, BackendError> {
    let ips: Vec<_> = timeout(BACKEND_TIMEOUT, lookup_host((host, port)))
        .await
        .map_err(|err| BackendError::new(err.to_string()))?
        .map_err(|err| BackendError::new(err.to_string()))?
        .filter(|addr| addr.is_ipv4() == ipv4)
        .map(|addr| addr.ip())
        .collect();
    if ips.is_empty() {
        return Err(BackendError::new("no address matches mysql_protocol"));
    }
    Ok(ips)
}

impl Connection {
    async fn checkout(&self) -> Result<Conn, BackendError> {
        let snapshot = self.live.lock().await.clone();
        let failure = match checkout(&snapshot.pool).await {
            Ok(conn) => return Ok(conn),
            Err(err) => err,
        };
        let Some(ipv4) = self.ipv4 else {
            return Err(database_error(failure));
        };

        // mysql.go: NewMysql passes tcp4/tcp6 to Go's dialer, which resolves
        // the name on each dial. mysql_async's resolved IPs are frozen in
        // Opts: rebuild that pool when a failed dial discovers new addresses.
        let mut live = self.live.lock().await;
        if Arc::ptr_eq(&live, &snapshot) {
            let ips = resolve(live.opts.ip_or_hostname(), live.opts.tcp_port(), ipv4).await?;
            if live.opts.resolved_ips().as_ref() == Some(&ips) {
                return Err(database_error(failure));
            }
            let opts = OptsBuilder::from_opts(live.opts.clone()).resolved_ips(Some(ips));
            *live = Arc::new(PoolState::new(opts.into()));
        }
        let recovered = live.clone();
        drop(live);
        checkout(&recovered.pool).await.map_err(database_error)
    }
}

async fn checkout(pool: &Pool) -> mysql_async::Result<Conn> {
    timeout(BACKEND_TIMEOUT, pool.get_conn())
        .await
        .map_err(|err| Error::Other(Box::new(err)))?
}

async fn ping(pool: &Pool) -> mysql_async::Result<()> {
    let mut conn = QueryConnection::new(checkout(pool).await?);
    match timeout(BACKEND_TIMEOUT, conn.get().ping()).await {
        Ok(Ok(())) => {
            drop(conn.release());
            Ok(())
        }
        Ok(Err(err)) => Err(err),
        Err(err) => Err(Error::Other(Box::new(err))),
    }
}

fn database_error(error: Error) -> BackendError {
    BackendError::new(error.to_string())
}

async fn query_rows(
    conn: &mut Conn,
    query: &str,
    username: &str,
    access: Option<i32>,
) -> Result<Cells, BackendError> {
    let mut rows = match access {
        None => conn.exec_iter(query, (username,)).await,
        Some(access) => conn.exec_iter(query, (username, access)).await,
    }
    .map_err(database_error)?;
    let columns = rows.columns_ref().len();
    let mut cells = Cells::new(access);
    if columns > 1 {
        rows.drop_result().await.map_err(database_error)?;
        return Err(BackendError::new(format!(
            "scannable destination with >1 columns ({columns}) in result"
        )));
    }
    while let Some(mut row) = rows.next().await.map_err(database_error)? {
        cells.push(|| cell(row.take(0).unwrap_or(Value::NULL)))?;
        if access.is_none() {
            break;
        }
    }
    rows.drop_result().await.map_err(database_error)?;
    Ok(cells)
}

impl Connector for Connection {
    async fn query(
        &self,
        query: &str,
        username: &str,
        access: Option<i32>,
    ) -> Result<Cells, BackendError> {
        let mut conn = QueryConnection::new(self.checkout().await?);
        let result = timeout(
            BACKEND_TIMEOUT,
            query_rows(conn.get(), query, username, access),
        )
        .await
        .map_err(|err| BackendError::new(err.to_string()))?;
        if result.is_ok() {
            drop(conn.release());
        }
        result
    }

    async fn halt(&self, log: &Log) {
        let pool = self.live.lock().await.pool.clone();
        if let Err(err) = timeout(BACKEND_TIMEOUT, pool.disconnect())
            .await
            .map_err(|err| BackendError::new(err.to_string()))
            .and_then(|result| result.map_err(database_error))
        {
            log.error(format_args!("Mysql cleanup error: {err}"));
        }
    }
}

// database/sql convert.go: convertAssignRows converts numeric and byte
// values to a decimal string when scanning into sql.NullString or a string.
fn cell(value: Value) -> Result<Option<String>, BackendError> {
    Ok(Some(match value {
        Value::NULL => return Ok(None),
        Value::Bytes(bytes) => {
            String::from_utf8(bytes).map_err(|err| BackendError::new(err.to_string()))?
        }
        Value::Int(value) => value.to_string(),
        Value::UInt(value) => value.to_string(),
        Value::Float(value) => value.to_string(),
        Value::Double(value) => value.to_string(),
        // MySQL DATE/TIME values scan as their textual SQL representation.
        Value::Date(y, m, d, h, min, s, micros) => {
            if h == 0 && min == 0 && s == 0 && micros == 0 {
                format!("{y:04}-{m:02}-{d:02}")
            } else if micros == 0 {
                format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}")
            } else {
                format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}.{micros:06}")
            }
        }
        Value::Time(negative, days, h, m, s, micros) => {
            let sign = if negative { "-" } else { "" };
            let hours = u64::from(days) * 24 + u64::from(h);
            if micros == 0 {
                format!("{sign}{hours:02}:{m:02}:{s:02}")
            } else {
                format!("{sign}{hours:02}:{m:02}:{s:02}.{micros:06}")
            }
        }
    }))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    async fn accept_mysql(mut peer: TcpStream) -> TcpStream {
        let mut greeting = b"\x0a8.0.36\0\x2a\0\0\0abcdefgh\0\x01\x82\x2d\x02\0\x08\0\x15".to_vec();
        greeting.extend_from_slice(&[0; 10]);
        greeting.extend_from_slice(b"ijklmnopqrst\0mysql_native_password\0");
        let mut head = (greeting.len() as u32).to_le_bytes();
        head[3] = 0;
        peer.write_all(&head).await.unwrap();
        peer.write_all(&greeting).await.unwrap();

        peer.read_exact(&mut head).await.unwrap();
        assert_eq!(head[3], 1);
        head[3] = 0;
        let len = u32::from_le_bytes(head) as usize;
        peer.read_exact(&mut vec![0; len]).await.unwrap();
        peer.write_all(b"\x07\0\0\x02\0\0\0\x02\0\0\0")
            .await
            .unwrap();
        peer
    }

    #[tokio::test]
    async fn mysql_address_family_pool_re_resolves_after_a_failed_dial() {
        let healthy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = healthy.local_addr().unwrap().port();
        let stale = TcpListener::bind(("127.0.0.2", port)).await.unwrap();
        let options = OptsBuilder::default()
            .ip_or_hostname("127.0.0.1")
            .tcp_port(port)
            .user(Some("user"))
            .prefer_socket(false)
            .max_allowed_packet(Some(4096))
            .wait_timeout(Some(30))
            .resolved_ips(Some(vec!["127.0.0.2".parse::<IpAddr>().unwrap()]));
        let connection = Connection {
            live: Mutex::new(Arc::new(PoolState::new(options.into()))),
            ipv4: Some(true),
        };
        let failover = async {
            let (old, _) = stale.accept().await.unwrap();
            drop(old);
            drop(stale);
            let (peer, _) = healthy.accept().await.unwrap();
            accept_mysql(peer).await
        };
        let (conn, _peer) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(connection.checkout(), failover)
        })
        .await
        .unwrap();
        assert_eq!(conn.unwrap_or_else(|err| panic!("{err}")).id(), 42);
    }

    #[tokio::test]
    async fn caller_cancellation_does_not_recycle_an_unanswered_mysql_query() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let options = OptsBuilder::default()
            .ip_or_hostname("127.0.0.1")
            .tcp_port(port)
            .user(Some("user"))
            .prefer_socket(false)
            .max_allowed_packet(Some(4096))
            .wait_timeout(Some(30));
        let connection = Connection {
            live: Mutex::new(Arc::new(PoolState::new(options.into()))),
            ipv4: None,
        };
        let service = async {
            let (peer, _) = listener.accept().await.unwrap();
            let mut peer = accept_mysql(peer).await;
            let len = peer.read_u32_le().await.unwrap() & 0x00ff_ffff;
            let mut command = vec![0; len as usize];
            peer.read_exact(&mut command).await.unwrap();
            assert_eq!(&command[..1], b"\x16"); // COM_STMT_PREPARE
            peer
        };
        let mut peer = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::select! {
                res = connection.query("SELECT ?", "user", None) => {
                    assert!(res.is_ok(), "query failed before cancellation");
                    panic!("query completed before the server sent a response");
                }
                peer = service => peer,
            }
        })
        .await
        .unwrap();
        let mut closing = Vec::new();
        tokio::time::pause();
        timeout(
            std::time::Duration::from_secs(2),
            peer.read_to_end(&mut closing),
        )
        .await
        .unwrap()
        .unwrap();
    }
}
