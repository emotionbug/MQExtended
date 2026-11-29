# Upgrades

Upgrading keeps your data. On a single server you stop the broker, swap the program and start it again. In a cluster you do the same on one broker at a time while the others keep serving. Nothing has to be exported or converted.

## Before you upgrade

- **Move one release line at a time.** Go from 1.2 to 1.3, not straight to 1.4. Patch releases (the last number) can be installed in any order, forward or back.
- **Decide whether you need a way back.** You can return to the older release until the new one has changed the format of the stored data. To be able to return after that, take a [backup](backup-and-restore.md) first.
- **Do not change cluster members during an upgrade.** Finish the upgrade, then [add or remove members](cluster.md#changing-membership).

[State versions](#state-versions) explains the rules behind these points.

## Standalone broker

Stop the broker, replace the binary and start it. The new release reads the saved `.mqx` file and from then on saves it in its own format.

Before a minor upgrade, copy the `.mqx` file while the broker is stopped. Once the new release has saved, the previous release can no longer read the file, and going back means restoring that copy.

## Upgrade or roll back the standalone service

These steps are for a broker installed as in [Install on Linux](../install/linux.md#install-a-standalone-linux-service).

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

1. Check that every member is `Alive` in `/api/v1/mqx/cluster` and that `/api/v1/mqx/ready` returns `200` on each node.
2. Upgrade one node: stop it, install the new release and start it with the same configuration and data directory. Take followers first and the leader (`raft.leader`) last.
3. Wait until that node's `/api/v1/mqx/ready` returns `200` and the other nodes report it `Alive`. Then take the next node.

On Kubernetes, [`helm upgrade`](../install/kubernetes.md#restart-and-upgrade) does these steps for every voter.

Old and new releases run together during the upgrade. Upgraded nodes keep writing the data format the cluster already uses, so nodes that are not upgraded yet can read everything. When every voter and learner is `Alive` on the new release, the cluster switches to the new format by itself. The switch needs no setting and no restart, and each node logs `Cluster state version activated`. A member that is down or still runs the old release holds the switch back. [Remove it](cluster.md#changing-membership) if it will not return.

To follow the upgrade, look at `/api/v1/mqx/cluster`: `membership.state_version` is the format in use, and each member's `state_versions` is the range (`[oldest, newest]`) its release supports. The `mqx_raft_state_version` gauge shows the format in use on each node.

**Going back.** Until the last member is upgraded, the cluster has not switched. Roll the upgraded nodes back to the previous release one at a time, the same way. After the switch, the previous release refuses to start. Going back then means stopping every node and restoring the [cold backup](backup-and-restore.md#cold-backup-and-restore) taken before the upgrade, which loses later changes. A cold backup needs every node stopped, so plan that downtime before the upgrade if you need a way back.

A node you add later must run a release that supports the format in use. The cluster refuses a joiner that does not.

## State versions

Everything a broker stores or copies to other brokers carries a **state version**: the standalone `.mqx` file, Raft WAL entries and snapshots, and replicated commands. Each release reads a range of state versions and writes the newest one in that range. A cluster writes the version every member supports, the **active** state version. When it raises that version, the change takes effect at the same position in the log on every node.

- A patch release (`x.y.Z`) keeps the state version. That is why you can move between patch releases of the same minor release in either direction.
- A new minor or major release reads the state version of the release line before it. That is why you upgrade one release line at a time.
- A release that cannot read the stored state version stops at startup with `… uses state version N; this release supports A through B`. The exit status is 1 on a standalone broker and 3 on a cluster node. It does not run [automatic recovery](cluster.md#automatic-recovery) and does not move, rewrite or discard the data. Start a release that supports the version, or restore the backup taken before the upgrade.
