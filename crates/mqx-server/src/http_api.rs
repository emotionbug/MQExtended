use std::{
    convert::Infallible,
    fmt::Write as _,
    io,
    path::Path,
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use mqx_broker::{Broker, MOSQUITTO_VERSION, SecurityHandle};
use percent_encoding::percent_decode_str;
use serde_json::json;
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    time::{Instant, Sleep, timeout},
};
use tokio_util::io::ReaderStream;

use crate::{Connection, ListenerProtocol, Server, ServerConfig};

type Error = Box<dyn std::error::Error + Send + Sync>;
type Body = UnsyncBoxBody<Bytes, Error>;

const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const SERVE_LOOP_DEADLINE: Duration = Duration::from_secs(120);

/// Keep liveness local so a surviving minority is not restarted for quorum loss.
pub async fn broker_is_live(broker: &Broker) -> bool {
    timeout(Duration::from_secs(1), broker.check_local_liveness())
        .await
        .unwrap_or(false)
}

/// The HTTP API shares the listener's reloadable security handle, but does not
/// create MQTT sessions or increment counters when serving HTTP requests.
#[derive(Clone)]
pub struct HttpApi {
    listeners: tokio::sync::watch::Sender<Bytes>,
    copies: Arc<[usize]>,
    anonymous: Arc<[bool]>,
    serve_loop: tokio::sync::watch::Receiver<Instant>,
}

impl HttpApi {
    pub fn new(config: &ServerConfig, server: &Server) -> Self {
        let copies: Arc<[_]> = config
            .listeners
            .iter()
            .enumerate()
            .map(|(i, listener)| {
                if config.local_only && listener.protocol == ListenerProtocol::Mqtt {
                    server.listener_socket_count(i)
                } else {
                    1
                }
            })
            .collect();
        let anonymous: Arc<[_]> = config
            .listeners
            .iter()
            .map(|listener| config.allow_anonymous_for(listener))
            .collect();
        let listeners =
            tokio::sync::watch::Sender::new(Self::inventory(config, &copies, &anonymous));
        Self {
            listeners,
            anonymous,
            copies,
            serve_loop: server.watch_serve_loop(),
        }
    }

    pub fn reload_access(&self, bound: &ServerConfig, fresh: &ServerConfig) {
        let anonymous: Vec<_> = fresh
            .listeners
            .iter()
            .map(|l| fresh.allow_anonymous_for(l))
            .collect();
        self.listeners
            .send_replace(Self::inventory(bound, &self.copies, &anonymous));
    }

    fn inventory(config: &ServerConfig, copies: &[usize], anonymous: &[bool]) -> Bytes {
        // src/http_api.c: http_api__process_listeners reports config order,
        // including its own endpoint, and tests cert/key presence, not handshakes.
        let mut response = String::from("{\n\t\"listeners\":\t[");
        let mut first = true;
        for (index, listener) in config.listeners.iter().enumerate() {
            let protocol = match listener.protocol {
                ListenerProtocol::Mqtt => "mqtt",
                ListenerProtocol::Websockets => "websockets",
                ListenerProtocol::HttpApi => "httpapi",
            };
            let allowed = anonymous[index];
            let tls = listener.tls.certfile.is_some() && listener.tls.keyfile.is_some();
            let mtls = listener.tls.require_certificate;
            // listeners__start_local_only adds a distinct config entry for each
            // MQTT loopback socket that actually opened.
            for _ in 0..copies[index] {
                if !first {
                    response.push_str(", ");
                }
                first = false;
                // src/http_api.c: http_api__process_listeners identifies a
                // Unix listener by its path instead of its zero port.
                if let Some(path) = &listener.unix_socket_path {
                    let path = serde_json::to_string(&path.to_string_lossy()).unwrap();
                    write!(response, "{{\n\t\t\t\"path\":\t{path}").unwrap();
                } else {
                    write!(response, "{{\n\t\t\t\"port\":\t{}", listener.port).unwrap();
                }
                write!(response, ",\n\t\t\t\"protocol\":\t\"{protocol}\",\n\t\t\t\"tls\":\t{tls},\n\t\t\t\"mtls\":\t{mtls},\n\t\t\t\"allow_anonymous\":\t{allowed}\n\t\t}}").unwrap();
            }
        }
        response.push_str("]\n}");
        Bytes::from(response)
    }

    pub async fn serve(
        &self,
        connection: Connection,
        broker: &Broker,
        security: &SecurityHandle,
        ready: &(impl Fn() -> bool + Sync),
    ) -> Result<(), hyper::Error> {
        let root = connection.listener.http_dir.as_deref();
        let anonymous = self.anonymous[connection.listener_index];
        let write_timer = pin!(tokio::time::sleep(Duration::ZERO));
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP_IDLE_TIMEOUT)
            .serve_connection(
                TokioIo::new(HttpIo {
                    inner: connection.stream,
                    write_timer,
                    write_pending: false,
                }),
                service_fn(|request| async move {
                    let response = timeout(
                        HTTP_IDLE_TIMEOUT,
                        self.request(request, broker, security, anonymous, root, ready),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        respond(StatusCode::GATEWAY_TIMEOUT, "Request timed out\n")
                    });
                    Ok::<_, Infallible>(response)
                }),
            )
            .await
    }

    async fn request(
        &self,
        request: Request<Incoming>,
        broker: &Broker,
        security: &SecurityHandle,
        anonymous: bool,
        root: Option<&Path>,
        ready: &(impl Fn() -> bool + Sync),
    ) -> Response<Body> {
        // src/http_api.c: http_api_handler checks method before credentials.
        if request.method() != Method::GET {
            return respond(StatusCode::METHOD_NOT_ALLOWED, "Invalid HTTP Method\n");
        }
        let path = percent_decode_str(request.uri().path()).decode_utf8_lossy();
        let credentials = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| basic_credentials(value.as_bytes()));
        let pair = credentials.as_deref().and_then(|value| {
            let colon = value.iter().position(|&byte| byte == b':')?;
            Some((&value[..colon], &value[colon + 1..]))
        });
        let (username, password) = match pair {
            Some((user, password)) => {
                let user = user.split(|&byte| byte == 0).next().unwrap();
                let Ok(user) = std::str::from_utf8(user) else {
                    return unauthorized();
                };
                (Some(user), Some(password))
            }
            None => (None, None),
        };
        if !broker
            .http_read_allowed(security, username, password, anonymous, &path)
            .await
        {
            return unauthorized();
        }
        match path.as_ref() {
            "/api/v1/version" => api_response(MOSQUITTO_VERSION),
            "/api/v1/listeners" => api_response(self.listeners.borrow().clone()),
            "/api/v1/systree" => {
                // src/http_api.c: http_api__process_systree; json_help.c:
                // cJSON_AddIntToObject prints signed integer literals without f64 rounding.
                let mut data = String::from("{\n");
                for (index, (name, value)) in broker.sys_tree().entries().enumerate() {
                    if index != 0 {
                        data.push_str(",\n");
                    }
                    write!(data, "\t\"{name}\":\t{value}").unwrap();
                }
                data.push_str("\n}");
                api_response(data)
            }
            "/api/v1/mqx/ready" => health_response(
                !broker.memory_pressure() && ready(),
                "ready\n",
                "not ready\n",
            ),
            "/api/v1/mqx/live" => {
                // The accept tasks could still reply while the signal/reload
                // loop is wedged. Require progress on both paths.
                let progressing = self.serve_loop.borrow().elapsed() < SERVE_LOOP_DEADLINE;
                health_response(
                    progressing && broker_is_live(broker).await,
                    "live\n",
                    "not live\n",
                )
            }
            "/api/v1/mqx/cluster" => {
                let data = cluster_status(broker);
                let mut response = api_response(data.to_string());
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
                response
            }
            "/metrics" => {
                let mut response = respond(StatusCode::OK, prometheus(broker).await);
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8".parse().unwrap(),
                );
                response
            }
            _ if path
                .as_bytes()
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"/api/")) =>
            {
                not_found()
            }
            _ => static_file(root, &path).await,
        }
    }
}

struct HttpIo<'a, T> {
    inner: T,
    write_timer: Pin<&'a mut Sleep>,
    write_pending: bool,
}

impl<T> HttpIo<'_, T> {
    fn write_deadline<R>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if result.is_ready() {
            self.write_pending = false;
            return result;
        }
        // A peer that stops reading can block a streaming static file forever
        // without missing TCP keepalive probes. Bound idle writes, not file size.
        if !std::mem::replace(&mut self.write_pending, true) {
            self.write_timer
                .as_mut()
                .reset(Instant::now() + HTTP_IDLE_TIMEOUT);
        }
        if self.write_timer.as_mut().poll(cx).is_ready() {
            Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
        } else {
            Poll::Pending
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for HttpIo<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for HttpIo<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.write_deadline(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.write_deadline(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.write_deadline(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.write_deadline(cx, result)
    }
}

fn cluster_status(broker: &Broker) -> serde_json::Value {
    if let Some((node_id, applied, connected)) = broker.database_status() {
        return json!({
            "mode": "shared_database", "mqx_version": env!("CARGO_PKG_VERSION"),
            "node_id": node_id, "applied_index": applied, "connected": connected
        });
    }
    let Some(metrics) = broker.raft_metrics() else {
        return json!({ "mode": "standalone", "mqx_version": env!("CARGO_PKG_VERSION") });
    };
    let membership = broker
        .cluster_membership()
        .map(|membership| membership.status());
    json!({
        "mode": "cluster",
        "mqx_version": env!("CARGO_PKG_VERSION"),
        "membership": membership,
        "storage_pressure": broker.storage_pressure_nodes(),
        "auto_recover": metrics.auto_recover,
        "incarnation": metrics.incarnation,
        "last_survivor_event": metrics.last_survivor_event,
        "raft": {
            "node_id": metrics.node_id,
            "term": metrics.current_term,
            "leader": metrics.leader,
            "running": metrics.running,
            "last_log_index": metrics.last_log_index,
            "committed_index": metrics.committed_index,
            "applied_index": metrics.applied_index,
            "snapshot_index": metrics.snapshot_index,
            "purged_index": metrics.purged_index,
        },
    })
}

async fn prometheus(broker: &Broker) -> String {
    let stats = broker.metrics();
    let mut body = String::new();
    for (metric, kind, value) in [
        ("connections", "gauge", stats.connections),
        ("sessions", "gauge", stats.sessions),
        (
            "messages_received_total",
            "counter",
            stats.messages_received,
        ),
        ("messages_sent_total", "counter", stats.messages_sent),
        ("bytes_received_total", "counter", stats.bytes_received),
        ("bytes_sent_total", "counter", stats.bytes_sent),
        ("retained_messages", "gauge", stats.retained),
        ("subscriptions", "gauge", stats.subscriptions),
        ("shared_subscriptions", "gauge", stats.shared_subscriptions),
    ] {
        writeln!(body, "# TYPE mqx_{metric} {kind}\nmqx_{metric} {value}").unwrap();
    }
    if let Some(offset) = broker.cluster_clock_offset_seconds() {
        let name = "mqx_cluster_clock_offset_seconds";
        writeln!(body, "# TYPE {name} gauge\n{name} {offset}").unwrap();
    }
    if let Some(metrics) = broker.raft_metrics() {
        for (name, value) in [
            ("mqx_cluster_auto_recover", u64::from(metrics.auto_recover)),
            ("mqx_cluster_incarnation", metrics.incarnation),
            (
                "mqx_storage_available_bytes",
                metrics.storage_available_bytes,
            ),
            ("mqx_storage_reserve_bytes", metrics.storage_reserve_bytes),
            ("mqx_storage_pressure", u64::from(metrics.storage_pressure)),
        ] {
            writeln!(body, "# TYPE {name} gauge\n{name} {value}").unwrap();
        }
        if let Some(event) = metrics.last_survivor_event {
            let name = "mqx_cluster_last_recovery_timestamp_seconds";
            writeln!(
                body,
                "# TYPE {name} gauge\n{name}{{reason=\"{}\"}} {}",
                event.reason.as_str(),
                event.timestamp_seconds
            )
            .unwrap();
        }
        for (metric, value) in [
            ("commit", metrics.committed_index),
            ("apply", metrics.applied_index),
        ] {
            // Absent progress is not index zero.
            if let Some(value) = value {
                writeln!(
                    body,
                    "# TYPE mqx_raft_{metric}_index gauge\nmqx_raft_{metric}_index {value}"
                )
                .unwrap();
            }
        }
        if let Some(membership) = broker.cluster_membership() {
            let name = "mqx_raft_state_version";
            let version = membership.state_version();
            writeln!(body, "# TYPE {name} gauge\n{name} {version}").unwrap();
        }
        let name = "mqx_raft_snapshot_size_bytes";
        writeln!(
            body,
            "# TYPE {name} gauge\n{name} {}",
            metrics.snapshot_size_bytes
        )
        .unwrap();
    }
    if let Some(metrics) = broker.wal_metrics().await {
        write_wal_metrics(&mut body, metrics);
    }
    let database = broker.database_status();
    if let Some((_, applied, connected)) = database {
        for (name, value) in [
            ("connected", u64::from(connected)),
            ("apply_index", applied),
        ] {
            writeln!(body, "# TYPE mqx_db_{name} gauge\nmqx_db_{name} {value}").unwrap();
        }
        write_histogram(
            &mut body,
            "mqx_db_proposal_duration_seconds",
            stats.proposal_latency,
        );
    } else {
        write_histogram(
            &mut body,
            "mqx_raft_proposal_duration_seconds",
            stats.proposal_latency,
        );
    }
    if let Some(queue) = broker.proposal_queue_latency() {
        let name = if database.is_some() {
            "mqx_db_proposal_queue_seconds"
        } else {
            "mqx_raft_proposal_queue_seconds"
        };
        write_histogram(&mut body, name, queue);
    }
    if let Some(apply) = broker.raft_apply_latency() {
        write_histogram(&mut body, "mqx_raft_local_apply_wait_seconds", apply);
    }
    body
}

fn write_histogram(body: &mut String, name: &str, histogram: mqx_broker::ProposalHistogram) {
    writeln!(body, "# TYPE {name} histogram").unwrap();
    for (bound, count) in histogram.buckets {
        writeln!(body, "{name}_bucket{{le=\"{bound}\"}} {count}").unwrap();
    }
    writeln!(
        body,
        "{name}_bucket{{le=\"+Inf\"}} {}\n{name}_sum {}\n{name}_count {}",
        histogram.count, histogram.sum_seconds, histogram.count
    )
    .unwrap();
}

fn write_wal_metrics(body: &mut String, metrics: mqx_cluster::WalMetrics) {
    writeln!(
        body,
        "# TYPE mqx_raft_wal_pending_appends gauge\nmqx_raft_wal_pending_appends {}",
        metrics.pending_appends
    )
    .unwrap();
    for (name, value) in [
        (
            "mqx_raft_wal_appended_entries_total",
            metrics.appended_entries,
        ),
        ("mqx_raft_wal_sync_batches_total", metrics.sync_batches),
    ] {
        writeln!(body, "# TYPE {name} counter\n{name} {value}").unwrap();
    }
    for (name, kind, duration) in [
        (
            "mqx_raft_wal_sync_seconds_total",
            "counter",
            metrics.sync_time,
        ),
        (
            "mqx_raft_wal_oldest_pending_seconds",
            "gauge",
            metrics.oldest_pending,
        ),
        ("mqx_raft_wal_sync_max_seconds", "gauge", metrics.sync_max),
        ("mqx_raft_wal_write_max_seconds", "gauge", metrics.write_max),
        (
            "mqx_raft_wal_queue_wait_max_seconds",
            "gauge",
            metrics.queue_wait_max,
        ),
    ] {
        let value = duration.as_secs_f64();
        writeln!(body, "# TYPE {name} {kind}\n{name} {value}").unwrap();
    }
}

fn basic_credentials(value: &[u8]) -> Option<Vec<u8>> {
    let encoded = value.get(6..)?;
    if !value[..6].eq_ignore_ascii_case(b"Basic ") {
        return None;
    }
    STANDARD.decode(encoded).ok()
}

fn unauthorized() -> Response<Body> {
    let mut response = respond(StatusCode::UNAUTHORIZED, "Not authorised\n");
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        "Basic realm=\"Mosquitto API\"".parse().unwrap(),
    );
    response
}

fn not_found() -> Response<Body> {
    respond(StatusCode::NOT_FOUND, "Not found.\n")
}

fn health_response(healthy: bool, success: &'static str, failure: &'static str) -> Response<Body> {
    let mut response = if healthy {
        respond(StatusCode::OK, success)
    } else {
        respond(StatusCode::SERVICE_UNAVAILABLE, failure)
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn respond(status: StatusCode, body: impl Into<Bytes>) -> Response<Body> {
    let mut response = Response::new(
        Full::new(body.into())
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
}

fn api_response(body: impl Into<Bytes>) -> Response<Body> {
    let mut response = respond(StatusCode::OK, body);
    response
        .headers_mut()
        .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
    response
}

async fn static_file(root: Option<&Path>, url: &str) -> Response<Body> {
    // src/http_api.c: http__canonical_filename resolves links before checking
    // the directory boundary. The explicit root directory's doubled slash
    // never matches the resolved canonical filename.
    let Some(root) = root.filter(|root| root.parent().is_some()) else {
        return not_found();
    };
    if !url.starts_with('/') {
        return not_found();
    }
    let mut requested = root.to_path_buf();
    requested.push(url.trim_start_matches('/'));
    if url.ends_with('/') {
        requested.push("index.html");
    }
    let Ok(path) = tokio::fs::canonicalize(requested).await else {
        return not_found();
    };
    if !path.starts_with(root) || path == root {
        return not_found();
    }
    let Ok(metadata) = tokio::fs::metadata(&path).await else {
        return not_found();
    };
    if !metadata.is_file() {
        return not_found();
    }
    let (file, len) = match open_static_file(&path).await {
        Ok(Some(opened)) => opened,
        Ok(None) => return not_found(),
        Err(_) => {
            return respond(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal server error.\n",
            );
        }
    };
    let stream = ReaderStream::with_capacity(file.take(len), 65_536);
    let stream = tokio_stream::StreamExt::map(stream, |chunk| chunk.map(Frame::data));
    let body = StreamBody::new(stream).map_err(Into::into).boxed_unsync();
    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, len.into());
    response
}

async fn open_static_file(path: &Path) -> io::Result<Option<(File, u64)>> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        // This canonical path can be replaced after the earlier metadata
        // check. Do not follow a new link or wait for a FIFO writer on
        // Tokio's blocking pool, even if the request itself times out.
        options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW);
    }
    let Ok(file) = options.open(path).await else {
        return Ok(None);
    };
    let metadata = file.metadata().await?;
    Ok(metadata.is_file().then_some((file, metadata.len())))
}

#[cfg(test)]
mod metrics_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn opening_a_static_file_rejects_a_replacement_fifo_or_symlink() {
        use nix::{sys::stat::Mode, unistd::mkfifo};
        use std::{fs, os::unix::fs::symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("static");
        fs::write(&path, b"file").unwrap();
        let (mut file, len) = open_static_file(&path).await.unwrap().unwrap();
        assert_eq!(len, 4);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"file");
        fs::remove_file(&path).unwrap();
        mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        assert!(open_static_file(&path).await.unwrap().is_none());
        fs::remove_file(&path).unwrap();
        let target = dir.path().join("outside-canonical-path");
        fs::write(&target, b"not the previously resolved file").unwrap();
        symlink(target, &path).unwrap();
        assert!(open_static_file(&path).await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_http_writer_closes_only_after_last_progress() {
        use std::future::poll_fn;
        use tokio::io::{AsyncWriteExt, duplex};

        let (inner, mut client) = duplex(1);
        let mut io = HttpIo {
            inner,
            write_timer: pin!(tokio::time::sleep(Duration::ZERO)),
            write_pending: false,
        };
        let mut write = pin!(io.write_all(b"abc"));
        assert!(poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx).is_pending())).await);
        tokio::time::advance(Duration::from_secs(19)).await;
        assert_eq!(client.read_u8().await.unwrap(), b'a');
        assert!(poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx).is_pending())).await);
        tokio::time::advance(Duration::from_secs(19)).await;
        assert!(poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx).is_pending())).await);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(write.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(client.read_u8().await.unwrap(), b'b');
    }

    #[test]
    fn wal_metrics_uses_seconds_with_distinct_io_phases() {
        let mut body = String::new();
        write_wal_metrics(
            &mut body,
            mqx_cluster::WalMetrics {
                appended_entries: 15,
                pending_appends: 3,
                oldest_pending: Duration::from_millis(750),
                sync_batches: 5,
                sync_time: Duration::from_millis(2_500),
                sync_max: Duration::from_millis(1_500),
                write_max: Duration::from_micros(250),
                queue_wait_max: Duration::from_millis(20),
            },
        );
        for line in [
            "mqx_raft_wal_appended_entries_total 15",
            "mqx_raft_wal_pending_appends 3",
            "mqx_raft_wal_oldest_pending_seconds 0.75",
            "mqx_raft_wal_sync_batches_total 5",
            "# TYPE mqx_raft_wal_sync_seconds_total counter",
            "mqx_raft_wal_sync_seconds_total 2.5",
            "mqx_raft_wal_sync_max_seconds 1.5",
            "mqx_raft_wal_write_max_seconds 0.00025",
            "mqx_raft_wal_queue_wait_max_seconds 0.02",
        ] {
            assert!(body.lines().any(|actual| actual == line), "{line}");
        }
    }

    #[tokio::test]
    async fn standalone_scrape_has_no_raft_storage_metrics() {
        let broker = Broker::new(mqx_broker::BrokerConfig::default());
        let body = prometheus(&broker).await;
        assert!(body.contains("mqx_connections"));
        assert!(!body.contains("mqx_raft_wal_"));
        assert!(!body.contains("mqx_raft_proposal_queue_seconds"));
        assert!(!body.contains("mqx_raft_snapshot_size_bytes"));
        assert!(!body.contains("mqx_storage_"));
        assert!(!body.contains("mqx_cluster_clock_offset_seconds"));
    }

    #[tokio::test]
    async fn cluster_scrape_exposes_storage_gauges() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = mqx_cluster::ClusterConfig::new(
            1,
            "127.0.0.1:0".parse().unwrap(),
            [(1, "127.0.0.1:9001".parse().unwrap())].into(),
            dir.path().to_path_buf(),
            mqx_cluster::ClusterSecurity::InsecurePlaintext,
        );
        config.snapshot_policy = mqx_cluster::SnapshotPolicy::Never;
        let broker = Broker::clustered(mqx_broker::BrokerConfig::default(), config)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while broker.cluster_clock_offset_seconds().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("single voter applies its clock anchor");
        let body = prometheus(&broker).await;
        broker.shutdown_cluster().await.unwrap();
        assert!(body.contains(
            "# TYPE mqx_raft_snapshot_size_bytes gauge\nmqx_raft_snapshot_size_bytes 0\n"
        ));
        assert!(body.contains(
            "# TYPE mqx_cluster_clock_offset_seconds gauge\nmqx_cluster_clock_offset_seconds "
        ));
        assert!(body.contains("# TYPE mqx_raft_proposal_queue_seconds histogram\n"));
        for metric in ["mqx_storage_available_bytes", "mqx_storage_reserve_bytes"] {
            assert!(body.contains(&format!("# TYPE {metric} gauge\n{metric} ")));
        }
    }
}
