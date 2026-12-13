use std::process::Command;

use serde_json::json;

const BIN: &str = env!("CARGO_BIN_EXE_mqextended");
#[cfg(unix)]
const PERSISTENT_CONNECT: &[u8] = b"\x10\x0f\x00\x04MQTT\x04\x00\x00\x3c\x00\x03dev";

#[cfg(unix)]
async fn wait_ready(socket: &tokio::net::UnixDatagram) {
    let mut packet = [0; 32];
    let len = tokio::time::timeout(std::time::Duration::from_secs(10), socket.recv(&mut packet))
        .await
        .expect("broker did not send READY=1")
        .unwrap();
    assert_eq!(&packet[..len], b"READY=1");
}

#[cfg(unix)]
async fn connect_and_read_ack(addr: std::net::SocketAddr) -> [u8; 4] {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        socket.write_all(PERSISTENT_CONNECT).await.unwrap();
        let mut ack = [0; 4];
        socket.read_exact(&mut ack).await.unwrap();
        ack
    })
    .await
    .unwrap()
}

// Mosquitto src/mosquitto.c: main with --test-config validates only the configuration
// file and exits 0, or 3 when no file was given.
#[test]
fn test_config_checks_the_file_without_starting() {
    let dir = tempfile::tempdir().unwrap();
    // If invalid input is accidentally accepted, startup still cannot bind.
    let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = occupied.local_addr().unwrap().port();
    let good = dir.path().join("good.json");
    // The credential file does not exist: --test-config must not load it.
    std::fs::write(
        &good,
        json!({"standalone":true,
            "listeners": [{"port": port, "host": "127.0.0.1"}],
            "password_file": "/nonexistent/passwd",
            "log_dest": ["stderr"],
        })
        .to_string(),
    )
    .unwrap();
    let output = Command::new(BIN)
        .args(["--test-config", "-c"])
        .arg(&good)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bad = dir.path().join("bad.json");
    for input in [
        json!({"listeners":[{"port":port,"host":"127.0.0.1"}],"bridge_bogus":1}).to_string(),
        format!("listener {port} 127.0.0.1\n"),
    ] {
        std::fs::write(&bad, &input).unwrap();
        let output = Command::new(BIN)
            .args(["--test-config", "-c"])
            .arg(&bad)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{input}");
        let output = Command::new(BIN).arg("-c").arg(&bad).output().unwrap();
        assert_eq!(output.status.code(), Some(3), "{input}");
    }

    let output = Command::new(BIN).arg("--test-config").output().unwrap();
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn help_and_invalid_mosquitto_flags_are_actionable() {
    let output = Command::new(BIN).arg("-h").output().unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("Usage: mqextended")
    );
    // Missing option values and the unknown flag come from Mosquitto test/broker/16-cmd-args.py.
    for (arg, diagnostic) in [
        ("-p", "-p argument given, but no port specified."),
        ("-c", "-c argument given, but no config file specified."),
        ("--check-schema", "--check-schema requires -c FILE"),
        ("--print-schema", "--print-schema requires"),
        ("--unknown", "Unknown option '--unknown'."),
    ] {
        let output = Command::new(BIN).arg(arg).output().unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains(diagnostic)
        );
    }
}

#[test]
fn schema_commands_reject_ambiguous_or_unsupported_targets() {
    for args in [
        &["--print-schema", "sqlite"][..],
        &["--print-schema", "mysql", "--test-config"],
        &["--check-schema", "--test-config", "-c", "unused"],
        &["--print-schema", "oracle", "-c", "unused"],
    ] {
        let out = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("schema"));
    }
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config.path(), r#"{"standalone":true}"#).unwrap();
    let out = Command::new(BIN)
        .args(["--check-schema", "-c"])
        .arg(config.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires shared database mode"));
}

#[cfg(unix)]
#[tokio::test]
async fn invalid_credentials_on_sighup_stop_the_broker() {
    use std::{fs, net::TcpListener, process::Stdio, time::Duration};

    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use tokio::{net::UnixDatagram, time::timeout};
    for (option, good, bad) in [
        ("acl_file", "topic readwrite a/#", "topic readwrite a#"),
        ("password_file", "", "test:bad\n"),
    ] {
        let pin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = pin.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("broker.json");
        let rules = dir.path().join("rules");
        let log = dir.path().join("broker.log");
        let notify_path = dir.path().join("notify");
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        fs::write(&rules, good).unwrap();
        let mut options = json!({"standalone":true,
            "user":"root", "listeners":[{"port":addr.port(),"host":"127.0.0.1"}],
            "allow_anonymous":true,"log_type":["information","error"],"log_dest":[{"file":log}],
            "log_timestamp_format":"%Y","connection_messages":false,
        });
        options[option] = json!(rules);
        fs::write(&config, options.to_string()).unwrap();
        drop(pin);
        let child = tokio::process::Command::new(BIN)
            .arg("-c")
            .arg(&config)
            .env("NOTIFY_SOCKET", &notify_path)
            .env("TOKIO_WORKER_THREADS", "2")
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(child.id().unwrap() as i32);
        wait_ready(&notify).await;
        assert_eq!(connect_and_read_ack(addr).await, [0x20, 2, 0, 0]);
        fs::write(&rules, bad).unwrap();
        kill(pid, Signal::SIGHUP).unwrap();
        let output = timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        let log = fs::read_to_string(&log).unwrap();
        assert!(log.contains(&format!("Security reload failed: Unable to load {option}")));
        let (timestamp, _) = log.lines().next().unwrap().split_once(": ").unwrap();
        assert_eq!(timestamp.len(), 4);
        assert!(timestamp.bytes().all(|digit| digit.is_ascii_digit()));
        assert!(log.contains(": Reloading config."));
        assert!(!log.contains("New connection from"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_rejects_changes_to_listener_bind_scope() {
    use std::{fs, net::TcpListener, time::Duration};

    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use tokio::{net::UnixDatagram, time::timeout};

    let pin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = pin.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("broker.json");
    let log = dir.path().join("broker.log");
    let notify_path = dir.path().join("notify");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let mut options = json!({"standalone":true,
        "user": "root",
        "listeners": [
            {"port": port},
            {"port": 9883, "host": "127.0.0.1", "protocol": "http_api"},
        ],
        "log_dest": [{"file": log}],
    });
    fs::write(&config, options.to_string()).unwrap();
    drop(pin);
    let mut child = tokio::process::Command::new(BIN)
        .arg("-c")
        .arg(&config)
        .arg("-p")
        .arg(port.to_string())
        .env("NOTIFY_SOCKET", &notify_path)
        .env("TOKIO_WORKER_THREADS", "2")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = Pid::from_raw(child.id().unwrap() as i32);
    wait_ready(&notify).await;

    options["listeners"][0]["socket_domain"] = json!("ipv4");
    let mut local_only = options.clone();
    local_only["listeners"] = json!([]);
    for (attempt, options) in [options, local_only].into_iter().enumerate() {
        fs::write(&config, options.to_string()).unwrap();
        kill(pid, Signal::SIGHUP).unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                let log = fs::read_to_string(&log).unwrap();
                if log
                    .matches("Changing listeners or per_listener_settings requires a restart.")
                    .count()
                    > attempt
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the listener bind change was not rejected");
    }
    kill(pid, Signal::SIGTERM).unwrap();
    assert!(
        timeout(Duration::from_secs(10), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn password_file_reloads_without_sighup_and_keeps_last_valid_policy() {
    use std::{fs, net::TcpListener, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UnixDatagram},
        time::{sleep, timeout},
    };

    const ACCEPT: [u8; 4] = [0x20, 2, 0, 0];
    const NEXT: &[u8] = b"\x10\x1b\x00\x04MQTT\x04\xc2\x00\x3c\x00\x03dev\x00\x04next\x00\x04test";
    // Mosquitto test/broker/09-pwfile-parse-invalid.py: password "test".
    const HASH: &str = "$6$njERlZMi/7DzNB9E$iiavfuXvUm8iyDZArTy7smTxh07GXXOrOsqxfW6gkOYVXHGk+W+i/8d3xDxrMwEPygEBhoA8A/gjQC0N2M4Lkw==";
    let pin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = pin.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("broker.json");
    let rules = dir.path().join("passwd");
    let replacement = dir.path().join("replacement");
    let log = dir.path().join("broker.log");
    let notify_path = dir.path().join("notify");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    fs::write(&rules, format!("test:{HASH}\n")).unwrap();
    fs::write(
        &config,
        json!({"standalone":true,
            "user":"root","listeners":[{"port":addr.port(),"host":"127.0.0.1"}],
            "allow_anonymous":false,"password_file":rules,"log_type":["information","error"],
            "log_dest":[{"file":log}],"connection_messages":false,
        })
        .to_string(),
    )
    .unwrap();
    drop(pin);
    let mut child = tokio::process::Command::new(BIN)
        .arg("-c")
        .arg(&config)
        .env("NOTIFY_SOCKET", &notify_path)
        .env("TOKIO_WORKER_THREADS", "2")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_ready(&notify).await;

    let connect = async || {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(NEXT).await.unwrap();
        let mut ack = [0; 4];
        stream.read_exact(&mut ack).await.unwrap();
        ack
    };
    assert_ne!(
        timeout(Duration::from_secs(5), connect()).await.unwrap(),
        ACCEPT
    );
    fs::write(&replacement, format!("test:{HASH}\nnext:{HASH}\n")).unwrap();
    fs::rename(&replacement, &rules).unwrap();
    timeout(Duration::from_secs(30), async {
        while connect().await != ACCEPT {
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("new credentials were not loaded");

    fs::write(&rules, "test:bad\n").unwrap();
    timeout(Duration::from_secs(25), async {
        while !fs::read_to_string(&log)
            .unwrap()
            .contains("Automatic policy reload failed: Unable to load password_file")
        {
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the broker did not attempt to load the invalid password file");
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(
        timeout(Duration::from_secs(5), connect()).await.unwrap(),
        ACCEPT
    );
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires the Mosquitto 2.1.4 reference with Unix sockets"]
async fn unix_listener_replaces_stale_socket_and_unlinks_on_shutdown() {
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, PermissionsExt},
        path::PathBuf,
        process::Stdio,
        time::Duration,
    };

    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
        time::{sleep, timeout},
    };

    let reference = PathBuf::from(
        std::env::var_os("MOSQUITTO_BUILD_DIR")
            .expect("set MOSQUITTO_BUILD_DIR to the Mosquitto 2.1.4 build directory"),
    )
    .join("src/mosquitto")
    .canonicalize()
    .unwrap();
    let wait = Duration::from_secs(5);
    for (binary, is_reference) in [(reference, true), (PathBuf::from(BIN), false)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mqtt.sock");
        let log_path = dir.path().join("broker.log");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let (name, config) = if is_reference {
            (
                "broker.conf",
                "user root\nlistener 0 mqtt.sock\nlistener_allow_anonymous true\n\
             set_tcp_nodelay true\nlog_dest stderr\nlog_type all\n"
                    .to_owned(),
            )
        } else {
            ("broker.json", json!({"standalone":true,
                "user":"root","listeners":[{"port":0,"unix_socket_path":"mqtt.sock","listener_allow_anonymous":true}],
                "set_tcp_nodelay":true,"log_dest":["stderr"],"log_type":["all"],
            }).to_string())
        };
        fs::write(dir.path().join(name), config).unwrap();
        let mut child = tokio::process::Command::new(&binary)
            .args(["-c", name])
            .current_dir(dir.path())
            .env_remove("PUID")
            .env_remove("PGID")
            .env("TOKIO_WORKER_THREADS", "2")
            .stderr(Stdio::from(fs::File::create(&log_path).unwrap()))
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let (ack, pong) = timeout(wait, async {
            let mut stream = loop {
                if let Ok(stream) = UnixStream::connect(&path).await {
                    break stream;
                }
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "{binary:?} exited before accepting a Unix connection:\n{}",
                    fs::read_to_string(&log_path).unwrap(),
                );
                sleep(Duration::from_millis(10)).await;
            };
            // Mosquitto test/broker/01-connect-unix-socket.py checks MQTT CONNECT/CONNACK.
            stream
                .write_all(b"\x10\x17\x00\x04MQTT\x04\x02\x00\x3c\x00\x0bunix-socket")
                .await
                .unwrap();
            let mut ack = [0; 4];
            stream.read_exact(&mut ack).await.unwrap();
            stream.write_all(b"\xc0\x00").await.unwrap();
            let mut pong = [0; 2];
            stream.read_exact(&mut pong).await.unwrap();
            // Drain the disconnect before SIGTERM. In Mosquitto loop.c the
            // signal handler only clears g_run; racing it with mux__handle
            // on an active disconnect can leave epoll waiting for the next tick.
            stream.write_all(b"\xe0\x00").await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            (ack, pong)
        })
        .await
        .unwrap_or_else(|_| panic!("{binary:?} did not serve MQTT on its Unix socket"));
        assert_eq!(ack, [0x20, 2, 0, 0], "{binary:?}");
        assert_eq!(pong, [0xd0, 0], "{binary:?}");

        let metadata = fs::metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket(), "{binary:?}");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o770, "{binary:?}");
        let pid = Pid::from_raw(child.id().unwrap().try_into().unwrap());
        kill(pid, Signal::SIGTERM).unwrap();
        let status = timeout(Duration::from_secs(10), child.wait())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{binary:?} did not stop:\n{}",
                    fs::read_to_string(&log_path).unwrap()
                )
            })
            .unwrap();
        assert!(status.success(), "{binary:?} exited with {status}");
        assert!(
            !path.exists(),
            "{binary:?} left the listener pathname behind"
        );

        let log = fs::read_to_string(log_path).unwrap();
        assert!(log.contains("Opening unix listen socket on path mqtt.sock."));
        assert!(log.contains("New connection from mqtt.sock:0 on port 0."));
        assert!(!log.contains("Unable to set TCP_NODELAY"));
    }
}
