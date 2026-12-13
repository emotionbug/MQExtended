# Upgrade or roll back a broker

A rolling upgrade works only if both builds can use the same database and interpret the same state. Clients connected to a broker that stops must reconnect. A single broker has a service interruption during replacement.

## Before you upgrade

1. Record `mqextended --version`, the exact build or image tag, configuration and current release path. Keep the previous artifacts. `$SYS/broker/version` is the Mosquitto compatibility version, not the MQExtended build.
2. Check [state and schema compatibility](#state-versions). If compatibility is unknown, test the new build on an isolated restored copy. Do not run it against the live database to find out.
3. Take a [consistent backup](backup-and-restore.md). For standalone storage, stop the broker before copying its final save.
4. Run the target binary's `--test-config -c FILE`. Keep node IDs, shared limits, authentication and listener policies stable during the rollout.

### If you use SQL

Read the [installed schema history](../reference/database.md#inspect-mqtt-data). Use the SQL packaged with the **target** build.

- **Manual mode:** the DBA runs only missing numbered files, in order, and grants access to new tables. Run the target binary's `--check-schema -c FILE` with the broker login before starting it.
- **Auto mode:** startup can apply missing SQL. A preflight `--check-schema` does not install it. If a schema change is not compatible with the running brokers, stop them all **before** starting the first new binary.

Do not edit version rows. A schema that passes this check can still contain incompatible broker state or shared settings.

## Rolling upgrade of a cluster

For compatible builds, keep at least one other ready broker in service. On Linux, drain one broker, [replace its binary](#replace-a-linux-binary), then put it back in service before touching the next one. On [Kubernetes](../install/kubernetes.md#restart-and-upgrade), update the image tag and watch the StatefulSet rollout.

At each step check the logs, [readiness](monitoring.md) if configured, and a publish through the new broker to a subscriber on another broker. Stop the rollout on a failure. If the old process crashed, allow its [database lease](cluster.md#failure-and-recovery) to expire before reusing the ID.

For an incompatible upgrade, schedule downtime. Stop all writers and use the target build's documented migration procedure. A rolling restart cannot convert an incompatible store.

## Replace a Linux binary

For the [bundled service](../install/linux.md#install-a-linux-service), [verify the new bundle](../install/linux.md#check-a-staged-bundle) and set `bundle` to its absolute path and `release` to a new directory name. Stage it alongside the running version:

```sh
(
    set -eu
    cd "${bundle:?set bundle}"
    sha256sum --check --strict SHA256SUMS
    dest="/opt/mqextended/releases/${release:?set release}"
    sudo mkdir -m 0755 "$dest"
    sudo install -D -m 0755 bin/mqextended "$dest/bin/mqextended"
    sudo install -m 0644 LICENSE THIRD-PARTY-NOTICES RUST-COPYRIGHT.html "$dest/"
    sudo "$dest/bin/mqextended" --test-config -c /etc/mqextended/mqextended.json
)
readlink /opt/mqextended/current
```

Record the `readlink` result. Drain the broker, run `sudo systemctl stop mqextended.service` and check its journal for shutdown errors. For a standalone broker, take the [local backup](backup-and-restore.md#standalone-broker) now. Keep the current unit and configuration unless the new build requires changes.

```sh
sudo ln -s "releases/${release:?set release}" /opt/mqextended/.current-next &&
sudo mv -T /opt/mqextended/.current-next /opt/mqextended/current
```

If the link switch succeeded, run `sudo systemctl start mqextended.service` and check `systemctl status mqextended.service`. Run `sudo systemctl daemon-reload` before starting if you changed the unit or drop-ins.

## Roll back

- **Compatible store:** drain and stop the affected broker. Point `current` back to the recorded release using the same link switch, or restore the previous Helm values and image. Restore any changed configuration and verify service before continuing.
- **Incompatible store:** keep all writers stopped. Preserve a separate copy of the current state for investigation, then [restore the full pre-upgrade backup](backup-and-restore.md) and matching build. Writes after the backup are lost. Neither a binary downgrade nor a Helm rollback restores data.

## State versions

The current build reads and writes **broker state version 1**. SQL migration history describes the table layout. The state version describes what the stored data and journal entries mean. The broker also checks [shared settings](configuration.md#shared-settings) on startup.

This project is pre-release. Development builds can change the initial SQL or stored formats without a new version number. Matching version numbers alone do not guarantee that two development builds can share a store. Keep the exact build with each backup. For a disposable test database with an obsolete layout, start with a new empty database rather than patching its history.
