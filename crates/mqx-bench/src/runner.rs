use std::{
    env,
    fmt::{self, Write as _},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

#[path = "../../test-support/postgres.rs"]
mod postgres;
use postgres::Postgres;
use serde::Serialize;
use serde_json::json;
use tempfile::TempDir;
use tokio::time::{Instant, sleep, timeout};

use crate::{
    Error, Load, LoadResult, Resources, mqtt::Client, resources::Sample, workload::measured_load,
};

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Broker {
    Mosquitto,
    Standalone,
    Cluster,
}

impl fmt::Display for Broker {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::Mosquitto => "Mosquitto 2.1.4",
            Self::Standalone => "MQExtended standalone",
            Self::Cluster => "MQExtended 3-node",
        })
    }
}

#[derive(Debug, Clone)]
pub struct ComparisonOptions {
    /// Default parent for fresh broker state. Existing broker data is never reused.
    pub state_dir: PathBuf,
    pub broker_workers: usize,
    /// Run the same workload on this older executable before the candidate.
    pub baseline_bin: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Comparison {
    pub broker: Broker,
    pub build: &'static str,
    pub executable: PathBuf,
    pub resources: Resources,
    pub workload: Load,
    pub storage: &'static str,
    pub result: LoadResult,
}

/// Launch fresh processes per row and run each workload against all three brokers.
pub async fn compare(
    options: &ComparisonOptions,
    workloads: &[Load],
) -> Result<Vec<Comparison>, Error> {
    if options.broker_workers == 0 || workloads.is_empty() {
        return Err(Error::Configuration(
            "comparison needs broker workers and workloads",
        ));
    }
    let mosquitto = mosquitto_binary()?;
    let mqextended = mqextended_binary()?;
    let output = timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(&mosquitto)
            .arg("-h")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| Error::Timeout("checking the Mosquitto reference version"))??;
    let banner = String::from_utf8_lossy(&output.stdout);
    let version = banner.lines().next().unwrap_or("");
    if version != "mosquitto version 2.1.4" {
        return Err(Error::MosquittoVersion {
            path: mosquitto,
            version: version.to_owned(),
        });
    }
    let baseline = options.baseline_bin.clone().map(binary).transpose()?;
    let mut builds = vec![(Broker::Mosquitto, "reference", &mosquitto)];
    for broker in [Broker::Standalone, Broker::Cluster] {
        if let Some(old) = &baseline {
            builds.push((broker, "baseline", old));
        }
        builds.push((broker, "candidate", &mqextended));
    }
    let mut results = Vec::with_capacity(workloads.len() * builds.len());
    for workload in workloads {
        for &(broker, build, binary) in &builds {
            let autosave = !workload.clean_session && !matches!(broker, Broker::Cluster);
            let processes = Processes::start(broker, binary, options, autosave).await?;
            let sample = || Sample::read(processes.nodes.iter().map(|node| node.child.id()));
            let idle = sample();
            let (result, connected, drained) =
                measured_load(&processes.addresses, workload, sample)
                    .await
                    .map_err(|source| {
                        let mut logs = String::new();
                        for (idx, node) in processes.nodes.iter().enumerate() {
                            writeln!(logs, "Node {}:\n{}", idx + 1, node.log_tail()).unwrap();
                        }
                        Error::Workload {
                            broker,
                            pattern: workload.pattern,
                            qos: workload.qos,
                            source: Box::new(source),
                            logs,
                        }
                    })?;
            results.push(Comparison {
                broker,
                build,
                executable: binary.clone(),
                resources: Resources::measure(idle, connected, drained, &result),
                workload: workload.clone(),
                storage: match broker {
                    Broker::Cluster => "shared-postgresql",
                    _ if autosave => "autosave",
                    _ => "memory",
                },
                result,
            });
        }
    }
    Ok(results)
}

fn binary(path: PathBuf) -> Result<PathBuf, Error> {
    let check = || {
        let resolved = path.canonicalize()?;
        if !resolved.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a file"));
        }
        Ok(resolved)
    };
    check().map_err(|source| Error::Binary { path, source })
}

fn mosquitto_binary() -> Result<PathBuf, Error> {
    let dir = env::var_os("MOSQUITTO_BUILD_DIR").ok_or(Error::Configuration(
        "set MOSQUITTO_BUILD_DIR to the Mosquitto 2.1.4 build directory",
    ))?;
    binary(PathBuf::from(dir).join("src/mosquitto"))
}

fn mqextended_binary() -> Result<PathBuf, Error> {
    let path = env::var_os("MQEXTENDED_RELEASE_BIN").map_or_else(
        || {
            env::var_os("CARGO_TARGET_DIR")
                .map_or_else(
                    || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"),
                    PathBuf::from,
                )
                .join("release/mqextended")
        },
        PathBuf::from,
    );
    binary(path)
}

struct Node {
    child: Child,
    log: PathBuf,
}

impl Node {
    fn error(&self, broker: Broker, node: usize, reason: String) -> Error {
        Error::Startup {
            broker,
            node,
            reason,
            log: self.log_tail(),
        }
    }

    fn log_tail(&self) -> String {
        (|| {
            let mut file = File::open(&self.log)?;
            let start = file.metadata()?.len().saturating_sub(16 * 1024);
            file.seek(SeekFrom::Start(start))?;
            let mut bytes = Vec::new();
            file.take(16 * 1024).read_to_end(&mut bytes)?;
            Ok::<_, io::Error>(String::from_utf8_lossy(&bytes).into_owned())
        })()
        .unwrap_or_else(|error| error.to_string())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Processes {
    nodes: Vec<Node>,
    addresses: Vec<SocketAddr>,
    // Drop the database and its directory only after the broker processes.
    directories: Vec<TempDir>,
    database: Option<Postgres>,
}

impl Processes {
    async fn start(
        broker: Broker,
        binary: &Path,
        options: &ComparisonOptions,
        autosave: bool,
    ) -> Result<Self, Error> {
        let nodes = if matches!(broker, Broker::Cluster) {
            3
        } else {
            1
        };
        let sockets = (0..nodes)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .collect::<io::Result<Vec<_>>>()?;
        let binds = sockets
            .iter()
            .map(TcpListener::local_addr)
            .collect::<io::Result<Vec<_>>>()?;
        let mut builder = tempfile::Builder::new();
        builder.prefix("mqx-bench-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let mut processes = Self {
            nodes: Vec::with_capacity(nodes),
            addresses: binds[..nodes].to_vec(),
            database: (nodes == 3).then(|| Postgres::start(&options.state_dir)),
            directories: Vec::with_capacity(nodes),
        };
        let workers = options.broker_workers.to_string();
        let config_filename = match broker {
            Broker::Mosquitto => "mosquitto.conf",
            Broker::Standalone | Broker::Cluster => "mqextended.json",
        };
        for (idx, address) in processes.addresses.iter().enumerate() {
            let node = idx + 1;
            let parent = &options.state_dir;
            processes.directories.push(builder.tempdir_in(parent)?);
            let dir = processes.directories[idx].path();
            let config = if matches!(broker, Broker::Mosquitto) {
                format!(
                    "listener {} 127.0.0.1\nallow_anonymous true\npersistence {autosave}\nconnection_messages false\nlog_type warning\nlog_type error\n",
                    address.port()
                )
            } else {
                let mut config = json!({
                    "listeners": [{"port": address.port(), "host": "127.0.0.1"}],
                    "allow_anonymous": true,
                    "connection_messages": false,
                    "log_type": ["warning", "error"]
                });
                if let Some(database) = &processes.database {
                    config["shared_database"] =
                        json!({"node_id":node,"connection_file":database.connection_file()});
                } else {
                    config["standalone"] = json!(true);
                    config["persistence"] = json!(autosave);
                }
                config.to_string()
            };
            fs::write(dir.join(config_filename), config)?;
        }
        drop(sockets);
        for idx in 0..nodes {
            let dir = processes.directories[idx].path();
            let log = dir.join("broker.log");
            let output = File::create(&log)?;
            let mut command = Command::new(binary);
            command
                .args(["-c", config_filename])
                .current_dir(dir)
                .stdin(Stdio::null())
                .stdout(output.try_clone()?)
                .stderr(output);
            if !matches!(broker, Broker::Mosquitto) {
                command.env("TOKIO_WORKER_THREADS", &workers);
            }
            let child = command.spawn().map_err(|source| Error::Binary {
                path: binary.to_owned(),
                source,
            })?;
            processes.nodes.push(Node { child, log });
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        for (idx, (node, &address)) in processes
            .nodes
            .iter_mut()
            .zip(&processes.addresses)
            .enumerate()
        {
            loop {
                if let Some(status) = node.child.try_wait()? {
                    return Err(node.error(broker, idx + 1, status.to_string()));
                }
                let probe = timeout(
                    Duration::from_millis(500),
                    Client::connect(address, format!("bench-readiness-{idx}"), true),
                )
                .await;
                if let Ok(Ok((mut client, _, _))) = probe {
                    client.disconnect().await?;
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(node.error(
                        broker,
                        idx + 1,
                        format!("no MQTT CONNACK from {address}"),
                    ));
                }
                sleep(Duration::from_millis(25)).await;
            }
        }
        Ok(processes)
    }
}
