# Install on Linux

Use a bundle built for your server. You do not need Rust on the server. The supplied systemd unit runs one broker; repeat the installation with a different `node_id` on each additional server. For an existing installation, follow [Upgrades](../operate/upgrades.md).

## Choose a bundle

| Server | Use |
| --- | --- |
| x86-64, including older glibc systems | `mqextended-x86_64-linux-static.tar.gz` |
| ARM64 (`aarch64`) | `mqextended-aarch64-linux-static.tar.gz` |
| ARMv7 hard float (`armv7l`) | `mqextended-armv7-linux-static.tar.gz` |
| Oracle database client | Native build matching the server's architecture, libc and OpenSSL 3, plus Oracle Instant Client Basic |

Check the architecture with `uname -m`. Static bundles include musl and OpenSSL and do not link to the device's glibc. A publish, subscribe and shutdown smoke test passed on CentOS 6.10 x86-64 with glibc 2.12 and kernel `2.6.32-754.el6`. Check the binary on your target kernel. The supplied unit requires systemd 245 or later; the binary does not. On an older system use your supervisor to run `bin/mqextended -c /etc/mqextended/mqextended.json` as an unprivileged user.

The `-lite.tar.gz` variant keeps SQL storage, TLS, file authentication and Dynamic Security. It omits `auth-plug`, `go-auth` and `mqext_kms.so`. The broker rejects configurations requesting omitted plugins. Supply trusted CA certificates separately and replace the binary for updates to bundled libraries.

## Check a staged bundle

Use a [release archive](https://github.com/emotionbug/MQExtended/releases) and its published `SHA256SUMS` when available. For an unreleased x86-64 build, extract the `mqextended-x86_64-linux-static-<commit>` artifact from a trusted `main` CI run, or [build your own bundle](#linux-broker-build).

Compare the archive digest with the trusted release digest before unpacking. The checksums inside a bundle detect damage but cannot authenticate the download. Example for x86-64:

```sh
sha256sum mqextended-x86_64-linux-static.tar.gz
tar -xzf mqextended-x86_64-linux-static.tar.gz
bundle=$(cd mqextended-x86_64-linux-static && pwd)
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --version
```

For a native bundle, set `bundle` to its absolute path and run the last two checks. Keep the license notices with your copy.

## Install a Linux service

For a **new installation** only. Stop if the `mqextended` user, group or unit already exists, or if `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended` or `/var/lib/private/mqextended` already exists, even as a symlink. Check that `127.0.0.1:1883` is free.

### 1. Install the files

Set `release` to a unique directory name such as the source commit, without slashes. Keep `bundle` from the previous step. Run in the same shell:

```sh
(
    set -eu
    : "${release:?set release}"
    cd "${bundle:?set bundle}"
    sha256sum --check --strict SHA256SUMS
    sudo mkdir -m 0755 /opt/mqextended /etc/mqextended
    sudo mkdir -m 0755 /opt/mqextended/releases "/opt/mqextended/releases/$release"
    sudo install -D -m 0755 bin/mqextended "/opt/mqextended/releases/$release/bin/mqextended"
    sudo install -m 0644 LICENSE THIRD-PARTY-NOTICES RUST-COPYRIGHT.html "/opt/mqextended/releases/$release/"
    sudo install -m 0644 etc/mqextended.json /etc/mqextended/mqextended.json
    sudo install -m 0644 lib/systemd/system/mqextended.service /etc/systemd/system/mqextended.service
    sudo ln -s "releases/$release" /opt/mqextended/current
)
```

The [unit](../../packaging/linux/mqextended.service) creates a dynamic user and a private working directory at `/var/lib/mqextended`. Do not create that account or change the state directory's owner yourself. The service cannot read home directories or write to `/etc`.

### 2. Choose storage before starting

**SQL (default).** The [bundled JSON](../../packaging/linux/mqextended.json) uses PostgreSQL, `schema_mode: auto`, node ID 1 and `/etc/mqextended/database.conf`. Prepare the [connection file](../operate/cluster.md#configuration) and adjust the JSON for your engine, CA and node ID. For [RDS IAM](../operate/cluster.md#aws) omit the password. If a DBA owns the schema, [install it first](../reference/database.md#apply-the-sql-yourself) and set `schema_mode` to `manual`.

Give the dynamic user access through a dedicated group. For a new group and a connection file prepared in the current directory:

```sh
sudo groupadd --system mqx-db
sudo install -o root -g mqx-db -m 0640 database.conf /etc/mqextended/database.conf
sudo install -d -m 0755 /etc/systemd/system/mqextended.service.d
printf '[Service]\nSupplementaryGroups=mqx-db\n' | sudo tee /etc/systemd/system/mqextended.service.d/database.conf >/dev/null
```

**Without SQL.** Instead of installing a connection file, remove the entire `shared_database` object and set `"standalone": true` at the root. Set `"persistence": true` to keep [local state](../operate/backup-and-restore.md#standalone-broker). The default file in this unit is `/var/lib/mqextended/mosquitto.db.mqx`. SQL mode does not use that file.

### 3. Start and verify

```sh
sudo /opt/mqextended/current/bin/mqextended --test-config -c /etc/mqextended/mqextended.json
sudo systemctl daemon-reload
sudo systemctl start mqextended.service
systemctl status mqextended.service
sudo journalctl -u mqextended.service -n 50 --no-pager
```

`--test-config` running as root does not verify the service account's access or log in. Check the [database schema](../operate/cluster.md#check-the-connection) with the broker's credentials. Test the anonymous loopback listener from the server with Mosquitto clients:

```sh
mosquitto_pub -h 127.0.0.1 -t install/check -q 1 -r -m ok
mosquitto_sub -h 127.0.0.1 -t install/check -C 1 -W 5
mosquitto_pub -h 127.0.0.1 -t install/check -q 1 -r -n
```

Expect `ok`. The last command clears the retained test message. Enable boot startup with `sudo systemctl enable mqextended.service`.

The sample does **not** open a diagnostics port. Add a [local HTTP listener](../operate/monitoring.md#http-api) if you need probes. Configure [TLS and access controls](../operate/configuration.md#client-access) before accepting remote clients. For more servers, [add one broker at a time](../operate/cluster.md#add-or-remove-a-broker).

## Service behaviour

- The unit uses `Type=notify`, `Restart=on-failure`, `TimeoutStartSec=30min` and `WatchdogSec=5min`. The broker sends `READY=1` when startup completes. With this unit it checks [local liveness](../operate/monitoring.md#http-api) every 75 seconds before sending a watchdog notification. A panic terminates the process.
- On Unix the broker raises the soft file descriptor limit to the inherited hard limit. The unit sets `LimitNOFILE=1048576`. The broker reserves descriptors for internal work and budgets HTTP connections separately. At the limit, new connections wait in the listen backlog.
- With a custom unit that starts as root, the broker normally drops to `user` (default `mosquitto`) after reading the JSON but before opening keys, credential files and listeners. Numeric `PUID` and `PGID` can override the account. Check permissions after the drop. The bundled service already runs unprivileged.
- Use [reload or restart](../operate/configuration.md#reload-or-restart) to apply changes. `systemctl daemon-reload` rereads unit definitions, not broker JSON.

## Linux broker build

Run these commands on a **build machine**, not a memory-constrained target. From the repository root with the [Rust toolchain](../contributing/development.md#toolchain) installed, use a new output directory.

For static x86-64 on Debian or Ubuntu:

```sh
sudo apt-get install build-essential musl-tools perl python3
rustup target add x86_64-unknown-linux-musl
./scripts/stage-linux.sh --static mqextended-x86_64-linux-static
tar -czf mqextended-x86_64-linux-static.tar.gz mqextended-x86_64-linux-static
```

For ARM, install the matching Rust target, put a musl 1.2 cross-compiler on `PATH` and set `MQX_STATIC_TARGET`. Use `aarch64-unknown-linux-musl` with `aarch64-linux-musl-gcc`, or `armv7-unknown-linux-musleabihf` with `arm-linux-musleabihf-gcc`. See the [release workflow](../../.github/workflows/release.yml) for toolchains and QEMU checks.

For a native bundle, install `build-essential`, `pkg-config`, `libssl-dev` and `python3`, then run `./scripts/stage-linux.sh mqextended-native`. The target needs `libssl.so.3` and `libcrypto.so.3`. Add `--lite` before the output directory for a smaller bundle of either type.
