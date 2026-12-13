# Upgrades

For a compatible upgrade replace one broker at a time. Clients on that broker must reconnect.

## Before you upgrade

- Check the release notes for state compatibility. Do not mix incompatible formats.
- Back up the [database or local snapshot](backup-and-restore.md) and configuration before changing the deployment.
- Keep database settings, node IDs and policies stable during the rollout.

For a [DBA-managed database](cluster.md#apply-the-sql-yourself), check the target release before rolling out any broker. Read `version` from `mqextended.schema_migrations` on PostgreSQL or `mqextended_schema_migrations` on the other engines. Apply only missing numbered files from the new bundle, in order, then run the new `mqextended --check-schema -c /etc/mqextended/mqextended.json`. Do not edit the version rows yourself.

If your database predates the history table, `001_initial.sql` registers the existing tables without clearing messages. `auto` mode does this on startup. SQL schema versions are separate from the broker state format. If the new schema is incompatible with the old brokers, stop all brokers before applying it. To roll back an incompatible change, restore the whole database backup.

**SQL schema 1 to 2:** Stop all brokers and take a backup. Do not mix these versions. For manual mode, apply `002_mqtt.sql` and [grant access to the new tables](cluster.md#apply-the-sql-yourself). In auto mode, start one broker with permission to create the tables. On first start the broker converts the previous snapshot into MQTT rows and clears it in the same transaction. The journal keeps changes newer than that snapshot. Check [the rows](cluster.md#inspect-mqtt-data) and a persistent session before starting the other brokers. To go back to schema 1, restore the backup.

[State versions](#state-versions) explains the rules behind these points.

## Standalone broker

Stop the broker, replace the binary and start it. The new release reads the saved `.mqx` file and from then on saves it in its own format.

Before a minor upgrade, copy the `.mqx` file while the broker is stopped. Once the new release has saved, the previous release can no longer read the file, and going back means restoring that copy.

## Upgrade or roll back the standalone service

These steps are for a broker installed as in [Install on Linux](../install/linux.md#install-a-linux-service).

1. Check the new bundle and set `release` to a new release name. Put the new binary next to the running one:

   ```sh
   sudo mkdir -m 0755 "/opt/mqextended/releases/$release" &&
   sudo install -D -m 0755 "$bundle/bin/mqextended" "/opt/mqextended/releases/$release/bin/mqextended" &&
   sudo install -m 0644 "$bundle/LICENSE" "$bundle/THIRD-PARTY-NOTICES" "$bundle/RUST-COPYRIGHT.html" "/opt/mqextended/releases/$release/"
   ```

   Keep the installed configuration and unit unless you want other changes.

2. Stop the service with `sudo systemctl stop mqextended.service` and check its journal for save errors. Then back up `/etc/mqextended`, the unit and the contents of `/var/lib/mqextended`. Write down where `/opt/mqextended/current` points and keep that release.

3. Point `current` to the new release:

   ```sh
   sudo ln -s "releases/$release" /opt/mqextended/.current-next &&
   sudo mv -T /opt/mqextended/.current-next /opt/mqextended/current
   ```

   If the configuration or unit changes, install the new files and run `sudo systemctl daemon-reload`.

4. Start the service. Check readiness and client traffic as you did on first install.

To roll back, stop the service, keep a separate backup of the state as it is now, and point `current` back to the previous release. Restore the old configuration and unit if they changed, and run `sudo systemctl daemon-reload` after restoring the unit.

- After a patch upgrade, the previous release starts on the current state.
- After a minor upgrade, the previous release refuses the newer state and leaves the file untouched. Restore the state backup from step 2 before starting it. Changes made since that backup are lost.

## Rolling upgrade of a cluster

1. Check that the other brokers are ready. Drain one broker from the load balancer and stop it cleanly.
2. Replace its executable, keeping the node ID and connection file. Start it and check `/api/v1/mqx/ready` and a test publish.
3. Put it back in service before repeating on the next broker. On [Kubernetes](../install/kubernetes.md#restart-and-upgrade), the StatefulSet controls this sequence.

## State versions

The database stores the state format version and the shared broker settings. Startup rejects incompatible data rather than resetting it. If a release changes the format, use its migration procedure with all writers stopped. For rollback to an incompatible build, restore the backup first. Writes after that backup will be lost.

A legacy broker data directory cannot be used as a SQL connection file. Keep the previous deployment and its backup until you have validated the new one. There is no automatic conversion from a previous cluster log.
