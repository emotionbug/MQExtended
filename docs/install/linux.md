# Install on Linux

You don't need Rust on the server. Use a static bundle for a device with an old glibc, or a native build that matches the installed libraries.

For other cases, see [Cluster](../operate/cluster.md) to join several servers, [Migrating from Mosquitto](migrate-from-mosquitto.md) to replace a Mosquitto you already run, and [Upgrades](../operate/upgrades.md) to install a newer version.

## Linux broker build

### Static bundle

Choose a `.tar.gz` archive on [GitHub Releases](https://github.com/emotionbug/MQExtended/releases) to match `uname -m` on the device. Verify the download against the release's `SHA256SUMS`. Each archive includes musl and OpenSSL; it doesn't use the device's glibc.

| Device | Archive |
| --- | --- |
| `x86_64` | `mqextended-x86_64-linux-static.tar.gz` |
| `aarch64` (ARM64) | `mqextended-aarch64-linux-static.tar.gz` |
| `armv7l` (ARMv7, hard float) | `mqextended-armv7-linux-static.tar.gz` |

Use the `-lite.tar.gz` variant if you don't need external authentication plugins or the KMS plugin. It keeps file passwords, ACLs, TLS and clustering. Configurations that require an omitted plugin are rejected, not run without authentication. Check your own configuration before replacing a broker.

For an unreleased x86_64 build, unzip the `mqextended-x86_64-linux-static-<commit>` artifact from a successful `main` CI run and copy the `.tar.gz` inside to the device.

The broker passed an MQTT publish/subscribe and shutdown test on the CentOS 6.10 x86_64 kernel (`2.6.32-754.el6`) with glibc 2.12. A different device kernel can behave differently. For TLS, supply the CA certificates your connections trust. To pick up a fix in a bundled library, replace the broker binary.

If you want to make the same archive yourself, run these commands **on an x86_64 Debian or Ubuntu build machine** with Rust installed:

```sh
sudo apt-get install build-essential musl-tools perl python3
rustup target add x86_64-unknown-linux-musl
./scripts/stage-linux.sh --static mqextended-x86_64-linux-static
tar -czf mqextended-x86_64-linux-static.tar.gz mqextended-x86_64-linux-static
```

Add `--lite` to either staging command for a smaller binary (`cargo build --release -p mqx-server --no-default-features` for a local build).

To cross-compile, install the matching Rust target, put the musl 1.2 cross-compiler on `PATH` and set `MQX_STATIC_TARGET`. Use `aarch64-unknown-linux-musl` with `aarch64-linux-musl-gcc`, or `armv7-unknown-linux-musleabihf` with `arm-linux-musleabihf-gcc`. The [release workflow](../../.github/workflows/release.yml) lists the toolchains and runs the binaries under QEMU.

### Native bundle

For a server with the same architecture, a compatible libc and OpenSSL 3 (`libssl.so.3` and `libcrypto.so.3`), run `./scripts/stage-linux.sh /path/to/new-bundle` on the build machine. On Debian or Ubuntu, install `build-essential`, `pkg-config`, `libssl-dev` and `python3` there first. Both bundle types contain the binary, a loopback configuration, a systemd unit, checksums and license notices. Keep the notices with the binary when you copy it to other devices.

## Check a staged bundle

On the device, unpack the static archive and check it as a regular user. For a native bundle, skip `tar` and point `bundle` at the directory you copied.

```sh
tar -xzf mqextended-x86_64-linux-static.tar.gz
bundle=$(cd mqextended-x86_64-linux-static && pwd)
(cd "$bundle" && sha256sum -c SHA256SUMS)
"$bundle/bin/mqextended" --version
```

The bundled configuration uses the [shared database](../operate/cluster.md) and listens on `127.0.0.1:1883`. Prepare `database.conf` before starting. Use the native build with Oracle Client for Oracle; musl builds cannot load it.

## Install a Linux service

These steps make a **new** installation. Stop if any of these already exist, even as symlinks: `mqextended.service`, the `mqextended` user or group, `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended` or `/var/lib/private/mqextended`. Make sure the port in the sample configuration is free.

The supplied unit needs systemd 245 or newer; the broker itself does not. Check the hashes before installing. If someone else gave you the bundle, compare the digest of `SHA256SUMS` with a copy you trust. The file inside the bundle shows damage, but it does not prove where the bundle came from.

Set `bundle` to the path of the bundle and `release` to a name for this release with no slashes, such as the source commit hash. Run this as an administrator on the server:

```sh
(
    set -eu
    cd "$bundle"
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

Install `database.conf` as a secret. With `DynamicUser=yes`, create a dedicated system group, give it read access to the file (`root:mqx-db`, mode `0640`), and add `SupplementaryGroups=mqx-db` in a `[Service]` drop-in. On AWS, use an [IAM role](../operate/cluster.md#aws) and a password-free file. Set a different `shared_database.node_id` on each server.

If a DBA manages the tables, set `"schema_mode": "manual"` in `shared_database` and [apply the release SQL](../operate/cluster.md#apply-the-sql-yourself) before starting the service.
Run `sudo /opt/mqextended/current/bin/mqextended --test-config -c /etc/mqextended/mqextended.json`. This checks the files, not the login. Then start the service:

1. Run `sudo systemctl daemon-reload`.
2. Run `sudo systemctl start mqextended.service`.
3. Check `systemctl status mqextended.service` and connect an MQTT client from the server itself.
4. When it works, turn on start at boot with `sudo systemctl enable mqextended.service`.

systemd creates the unprivileged account and the private state directory for the service. Do not create the account or change the directory's owner yourself. The service reads `/etc/mqextended/mqextended.json`, which root owns, and keeps its data in `mqextended.db.mqx` under `/var/lib/mqextended`.

The sample configuration accepts anonymous clients, so keep that listener on loopback. When you add credentials and TLS keys, give the service access to them without making the files readable by everyone.
