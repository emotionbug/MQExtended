# Install on Linux

This page installs one MQExtended broker on one Linux server, in three steps:

1. [Build](#linux-broker-build) the program and pack it into a bundle.
2. [Check the bundle](#check-a-staged-bundle) by running it as your own user. This step is optional.
3. [Install](#install-a-standalone-linux-service) the bundle as a systemd service.

For other cases, see [Cluster](../operate/cluster.md) to join several servers, [Migrating from Mosquitto](migrate-from-mosquitto.md) to replace a Mosquitto you already run, and [Upgrades](../operate/upgrades.md) to install a newer version.

## Linux broker build

You need the Rust toolchain, a C compiler and linker, `make`, `pkg-config`, the OpenSSL 3.x development headers and CA certificates. On Debian or Ubuntu the packages are `build-essential`, `pkg-config`, `libssl-dev` and `ca-certificates`. You do not need CMake or a Mosquitto build. The C tools are needed because the build compiles jemalloc through `tikv-jemallocator`.

Build the program:

```sh
cargo build --locked --release -p mqx-server --bin mqextended
target/release/mqextended --version
```

Then make a bundle with `./scripts/stage-linux.sh /path/to/new-bundle`. The script repeats the release build and puts the program, a sample JSON configuration, the systemd unit and a `SHA256SUMS` file into the new directory. The parent directory must exist and the destination must not. You can move the bundle directory as a whole. The unit in it expects the paths used in [Install a standalone Linux service](#install-a-standalone-linux-service).

Build on the oldest Linux you want to support, or on the same distribution as the server. The program loads the C library and OpenSSL 3.x (`libssl.so.3`, `libcrypto.so.3`) from the system it runs on. The lockfile fixes the Rust dependencies but not the compiler or the system libraries. To rebuild the same release later, write down the source revision, the output of `rustc -vV` and the build environment.

## Check a staged bundle

Before installing, you can run the bundle as a regular user. From the repository root, make a bundle in a temporary directory:

```sh
work=$(mktemp -d "$HOME/mqx-stage.XXXXXX")
bundle="$work/bundle"
./scripts/stage-linux.sh "$bundle"
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --version
"$bundle/bin/mqextended" --test-config -c "$bundle/etc/mqextended.json"
```

Check the systemd unit without installing it. The copy below changes only the start command, so that it points into the bundle:

```sh
sed "s|^ExecStart=.*|ExecStart=\"$bundle/bin/mqextended\" -c \"$bundle/etc/mqextended.json\"|" \
    "$bundle/lib/systemd/system/mqextended.service" > "$work/mqextended-stage-check.service"
systemd-analyze verify "$work/mqextended-stage-check.service"
```

Run the broker on a free port above 1024 (28883 here). `jq` changes the port in a copy of the sample configuration. The broker gets a read-only configuration file and a private working directory, which stands in for the state directory systemd would provide:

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

Connect an MQTT client to `127.0.0.1:28883`, then stop the broker with Ctrl-C. It should exit cleanly, and `test -s "$work/state/mqextended.db.mqx"` should succeed. This shows that the broker can read and write its files as an unprivileged user. `systemd-analyze verify` checks the unit file only, not the sandbox of the running service.

## Install a standalone Linux service

These steps make a **new** installation. Stop if any of these already exist, even as symlinks: `mqextended.service`, the `mqextended` user or group, `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended` or `/var/lib/private/mqextended`. Make sure the port in the sample configuration is free.

The server needs systemd 245 or newer and the [runtime libraries](#linux-broker-build) the program was built against. Check the hashes before installing. If someone else gave you the bundle, compare the digest of `SHA256SUMS` with a copy you trust. The file inside the bundle shows damage, but it does not prove where the bundle came from.

Set `bundle` to the path of the bundle and `release` to a name for this release with no slashes, such as the source commit hash. Run this as an administrator on the server:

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

Then start the service:

1. Run `sudo systemctl daemon-reload`.
2. Run `sudo systemctl start mqextended.service`.
3. Check `systemctl status mqextended.service` and connect an MQTT client from the server itself.
4. When it works, turn on start at boot with `sudo systemctl enable mqextended.service`.

systemd creates the unprivileged account and the private state directory for the service. Do not create the account or change the directory's owner yourself. The service reads `/etc/mqextended/mqextended.json`, which root owns, and keeps its data in `mqextended.db.mqx` under `/var/lib/mqextended`.

The sample configuration accepts anonymous clients, so keep that listener on loopback. When you add credentials and TLS keys, give the service access to them without making the files readable by everyone.
