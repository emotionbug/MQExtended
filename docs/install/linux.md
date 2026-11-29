# Install on Linux

Build and check a Linux release bundle, then install MQExtended as a standalone systemd service. To configure a cluster, follow the [cluster guide](../operate/cluster.md). To replace an existing Mosquitto deployment, follow the [migration guide](migrate-from-mosquitto.md). If you already run MQExtended, follow the [upgrade instructions](../operate/upgrades.md).

## Linux broker build

Install a native Rust toolchain, a C compiler and linker, `make`, `pkg-config`, OpenSSL 3.x development headers and CA certificates. The Linux broker builds jemalloc from C via `tikv-jemallocator`. For Debian or Ubuntu the build packages are `build-essential`, `pkg-config`, `libssl-dev` and `ca-certificates`. The broker does not need CMake or a Mosquitto build.

```sh
cargo build --locked --release -p mqx-server --bin mqextended
target/release/mqextended --version
```

Use `./scripts/stage-linux.sh /path/to/new-bundle` to repeat the locked release build for your native Linux target and stage the executable, sample JSON configuration, systemd unit and `SHA256SUMS`. The parent directory must exist; staging refuses an existing destination. The output can be moved as a directory. The unit assumes the paths in [Install a standalone Linux service](#install-a-standalone-linux-service).

Build on the oldest Linux userspace you intend to support, or on the deployment distro. The executable is dynamically linked and needs a compatible C runtime and OpenSSL 3.x runtime (`libssl.so.3`, `libcrypto.so.3`). The lockfile pins the Cargo dependencies, not the native toolchain or libraries; record the source revision, `rustc -vV` and the build environment to reproduce a release.

## Check a staged bundle

From the repository root, stage into a temporary directory as a regular user:

```sh
work=$(mktemp -d "$HOME/mqx-stage.XXXXXX")
bundle="$work/bundle"
./scripts/stage-linux.sh "$bundle"
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --version
"$bundle/bin/mqextended" --test-config -c "$bundle/etc/mqextended.json"
```

Verify the unit without installing it. Only the launch paths in this temporary copy point into the bundle:

```sh
sed "s|^ExecStart=.*|ExecStart=\"$bundle/bin/mqextended\" -c \"$bundle/etc/mqextended.json\"|" \
    "$bundle/lib/systemd/system/mqextended.service" > "$work/mqextended-stage-check.service"
systemd-analyze verify "$work/mqextended-stage-check.service"
```

Pick a free unprivileged port (28883 below). Use `jq` to change the staged sample's listener port, then run the broker with the read-only JSON file and a private working directory in place of systemd's state directory:

```sh
mkdir -m 0700 "$work/state"
jq '.listeners[0].port = 28883' "$bundle/etc/mqextended.json" > "$work/smoke.json"
chmod 0444 "$work/smoke.json"
(
    cd "$work/state" || exit
    umask 077
    unset MOSQUITTO_PERSISTENCE_LOCATION UMASK_SET NOTIFY_SOCKET
    exec "$bundle/bin/mqextended" -c "$work/smoke.json"
)
```

Connect a local MQTT client to `127.0.0.1:28883`, then stop the broker with Ctrl-C. Check that it exited cleanly and that `test -s "$work/state/mqextended.db.mqx"` succeeds. This checks the broker's file access as an unprivileged user; `systemd-analyze verify` checks the unit, not the running service's sandbox.

## Install a standalone Linux service

This is an opt-in **new** systemd installation. Do not proceed if `mqextended.service`, the `mqextended` user or group, or any of `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended` and `/var/lib/private/mqextended` already exist (including symlinks). Ensure the sample port is free before starting the service.

Use systemd 245 or newer and a host with the [matching runtime libraries](#linux-broker-build). Check the hashes before installing; when receiving a bundle from someone else, confirm the digest of `SHA256SUMS` against a trusted copy. A manifest shipped with the bundle detects corruption but does not authenticate its origin.

Set `bundle` to the path of your staged bundle and `release` to a unique directory name with no slashes, such as the source commit hash. Run the following only as an administrator on the intended deployment host:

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

