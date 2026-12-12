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

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};
use serde::Serialize;
use serde_json::{Map, json};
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
    /// Optional cluster-only overrides, in voter order. Empty means `state_dir` for all.
    pub voter_state_dirs: Vec<PathBuf>,
    pub broker_workers: usize,
    /// Run the same workload on this older executable before the candidate.
    pub baseline_bin: Option<PathBuf>,
}

impl ComparisonOptions {
    pub fn voter_state_dir(&self, index: usize) -> &Path {
        self.voter_state_dirs.get(index).unwrap_or(&self.state_dir)
    }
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
    if !matches!(options.voter_state_dirs.len(), 0 | 3) {
        return Err(Error::Configuration(
            "supply state parents for all three voters or none",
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
                    Broker::Cluster => "raft-quorum",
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

// A fresh CA for each comparison cluster. Its signing key never leaves memory.
fn cluster_ca() -> io::Result<CertifiedIssuer<'static, KeyPair>> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().map_err(io::Error::other)?;
    CertifiedIssuer::self_signed(params, key).map_err(io::Error::other)
}

fn node_credentials(dir: &Path, node: usize, ca: &CertifiedIssuer<'_, KeyPair>) -> io::Result<()> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, format!("mqx-node-{node}"));
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let key = KeyPair::generate().map_err(io::Error::other)?;
    let leaf = params.signed_by(&key, ca).map_err(io::Error::other)?;
    fs::write(dir.join("cert.pem"), leaf.pem())?;
    fs::write(dir.join("key.pem"), key.serialize_pem())
}

struct Processes {
    nodes: Vec<Node>,
    addresses: Vec<SocketAddr>,
    // Declaration order drops the processes before removing their configuration and WALs.
    directories: Vec<TempDir>,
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
        let sockets = (0..if nodes == 3 { nodes * 2 } else { nodes })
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
        let ca = (nodes == 3)
            .then(cluster_ca)
            .transpose()?
            .map(|ca| (ca.pem(), ca));
        let mut processes = Self {
            nodes: Vec::with_capacity(nodes),
            addresses: binds[..nodes].to_vec(),
            directories: Vec::with_capacity(nodes),
        };
        let workers = options.broker_workers.to_string();
        let config_filename = match broker {
            Broker::Mosquitto => "mosquitto.conf",
            Broker::Standalone | Broker::Cluster => "mqextended.json",
        };
        for (idx, address) in processes.addresses.iter().enumerate() {
            let node = idx + 1;
            let parent = if nodes == 3 {
                options.voter_state_dir(idx)
            } else {
                &options.state_dir
            };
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
                    "persistence": autosave,
                    "connection_messages": false,
                    "log_type": ["warning", "error"]
                });
                if let Some((pem, ca)) = &ca {
                    fs::write(dir.join("ca.pem"), pem)?;
                    node_credentials(dir, node, ca)?;
                    let peers: Map<_, _> = binds[nodes..]
                        .iter()
                        .enumerate()
                        .map(|(idx, peer)| ((idx + 1).to_string(), json!(peer)))
                        .collect();
                    config["cluster"] = json!({
                        "node_id": node,
                        "bind": binds[nodes + idx],
                        "data_dir": "raft",
                        "cafile": "ca.pem",
                        "certfile": "cert.pem",
                        "keyfile": "key.pem",
                        "peers": peers
                    });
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
