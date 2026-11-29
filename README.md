# MQExtended

A clustered MQTT broker in Rust that replaces Mosquitto without changing clients.

- **Mosquitto 2.1.4 compatibility.** Differential tests compare real MQTT 3.1, 3.1.1 and 5 client exchanges against Mosquitto. MQExtended reads Mosquitto password, ACL, dynamic-security and persistence files. The broker itself takes [JSON configuration](docs/configuration.md) only; translate `mosquitto.conf` before [migration](docs/migration.md).
- **Active-active cluster.** Any client can connect to any node behind one load-balanced address. Sessions, subscriptions, retained messages and persistent queues are replicated with Raft; losing one node of three loses none of them, and the lost node's wills are published once. Nodes can be added, removed and replaced while the cluster serves traffic. [Automatic recovery](docs/cluster.md#automatic-recovery) is enabled by default: after quorum loss a survivor can keep serving, at the cost of losing writes that only reached a discarded branch.
- **MQTT broker features.** TCP, TLS, WebSocket, Unix socket and PROXY protocol listeners; bridges (one owner per bridge in a cluster); persistence; built-in dynamic security with `mosquitto_ctrl`; built-in [mosquitto-auth-plug and mosquitto-go-auth](docs/auth-plugins.md) with their file, database, HTTP, JWT, LDAP and gRPC back-ends; `$SYS` topics and the HTTP API; systemd readiness, privilege drop and signals as the `mosquitto` process.
- **AWS workload login (opt-in).** `mqext_kms.so` verifies a short-lived CONNECT token against a pinned public key. IAM controls who may sign with the KMS key; the broker's `acl_file` controls MQTT access. No AWS calls per message. See [KMS-signed CONNECT](docs/auth-plugins.md#kms-signed-connect).
- **AWS IoT APIs and device sessions (opt-in).** Use [a dedicated endpoint](docs/aws-iot-endpoint.md) for SigV4 REST requests and separate listeners for enrolled MQTT devices. The registry, policies, shadows, Jobs and rules use local broker state; external services require explicit bindings. Ordinary MQTT listeners keep their own authentication.
- **Operations.** Mutual TLS between nodes, separate cluster status and MQTT readiness endpoints, Prometheus metrics, and a [cold restore procedure](docs/cluster.md#cold-backup-and-restore). [Qualify persistent QoS latency](docs/performance.md#qualify-the-deployment) on the target storage before production cutover.

## Quick start

**EKS:** [Install with Helm](docs/cluster.md#quick-start-on-eks). The default is three voting brokers on three workers, each with its own PVC. On a single worker, set `replicaCount=1` at install; MQTT will be unavailable during that Pod's restart.

Build a [Linux bundle](docs/development.md#linux-broker-build) into a fresh directory. This does not install or start a service.

```sh
work=$(mktemp -d)
bundle="$work/bundle"
./scripts/stage-linux.sh "$bundle"
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --test-config -c "$bundle/etc/mqextended.json"
```

The sample listens on `127.0.0.1:1883` only. Any local process can connect without credentials. See [staged checks](docs/development.md#check-a-staged-bundle) to run it as your own user on a spare port.

### Install a standalone Linux service

This is an opt-in **new** systemd installation, not a Mosquitto migration. Use [the migration guide](docs/migration.md) for an existing deployment and [the cluster guide](docs/cluster.md) for a cluster. Do not proceed if `mqextended.service`, the `mqextended` user or group, or any of `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended` and `/var/lib/private/mqextended` already exist (including symlinks). Ensure the sample port is free before starting the service.

Use systemd 245 or newer and a host with the [matching runtime libraries](docs/development.md#linux-broker-build). Check the hashes before installing; when receiving a bundle from someone else, confirm the digest of `SHA256SUMS` against a trusted copy. A manifest shipped with the bundle detects corruption but does not authenticate its origin.

From the staged bundle above, set `release` to a unique directory name with no slashes, such as the source commit hash. Run the following only as an administrator on the intended deployment host:

```sh
(
    set -eu
    cd "$bundle"
    sha256sum --check --strict SHA256SUMS
    sudo mkdir -m 0755 /opt/mqextended /etc/mqextended
    sudo mkdir -m 0755 /opt/mqextended/releases "/opt/mqextended/releases/$release"
    sudo install -D -m 0755 bin/mqextended "/opt/mqextended/releases/$release/bin/mqextended"
    sudo install -m 0644 etc/mqextended.json /etc/mqextended/mqextended.json
    sudo install -m 0644 lib/systemd/system/mqextended.service /etc/systemd/system/mqextended.service
    sudo ln -s "releases/$release" /opt/mqextended/current
)
```

Run `sudo systemctl daemon-reload`, then `sudo systemctl start mqextended.service`. Check `systemctl status mqextended.service` and connect a local MQTT client before opting in to boot startup with `sudo systemctl enable mqextended.service`.

Systemd supplies the unprivileged account and the private writable state directory; do not create an account or change the state directory's ownership yourself. The service reads the root-owned `/etc/mqextended/mqextended.json` and stores `mqextended.db.mqx` under `/var/lib/mqextended`, the managed state path. Keep the anonymous listener on loopback. For other configurations, arrange service access to credentials and TLS keys without making secret files world-readable.

### Upgrade or roll back the standalone service

Verify the new bundle and set `release` to a new release name. Stage the new binary without changing the running release:

```sh
sudo mkdir -m 0755 "/opt/mqextended/releases/$release" &&
sudo install -D -m 0755 "$bundle/bin/mqextended" "/opt/mqextended/releases/$release/bin/mqextended"
```

If the installed service already uses JSON, keep its configuration and unit unless you are opting in to other changes. If it uses an older line-based configuration, [translate it to JSON](docs/migration.md#1-check-the-configuration), validate it with the new binary, and prepare a unit whose `ExecStart` passes the JSON path.

Stop the service cleanly (`sudo systemctl stop mqextended.service`); check its journal for save errors before backing up `/etc/mqextended`, the unit and the contents of `/var/lib/mqextended`. Record the previous target of `/opt/mqextended/current` and keep that release. If changing the configuration path, install the new JSON file and updated unit and run `sudo systemctl daemon-reload` before starting the new release.

With the service stopped, point `current` to the new release:

```sh
sudo ln -s "releases/$release" /opt/mqextended/.current-next &&
sudo mv -T /opt/mqextended/.current-next /opt/mqextended/current
```

Start the service and check readiness and client traffic as on first install. To roll back, stop it, keep a separate backup of the post-upgrade state, and switch `current` back using the previous release name. Restore the old configuration if it changed. If you cannot establish that the old binary can read the new state, restore the pre-upgrade state backup before starting it; that discards changes since the backup. Restore the old unit and run `sudo systemctl daemon-reload` if the unit changed.

## Documentation

See [broker configuration](docs/configuration.md) for the JSON schema. [AGENTS.md](AGENTS.md) indexes the rest of [docs/](docs/).

## Build and test

```sh
cargo test --workspace
```

Differential and failover tests need Mosquitto reference builds and are `#[ignore]`d by default; see [docs/testing.md](docs/testing.md#differential-tests). CI runs both.
