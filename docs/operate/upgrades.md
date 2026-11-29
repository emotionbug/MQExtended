# Upgrades

Upgrade in place. A standalone broker restarts on the new release with its saved state. A cluster is upgraded one node at a time and keeps serving. You do not export, convert or reload state.

## State versions

Everything a broker persists or replicates carries a **state version**: the standalone `.mqx` file, Raft WAL entries and snapshots, and replicated commands. Each release reads a range of state versions and writes the newest one in that range.

- A patch release (`x.y.Z`) keeps the state version. Move between patch releases of the same minor release in either direction.
- A new minor or major release reads the state version of the release line before it. Upgrade one release line at a time; do not skip one.
- A release that cannot read the stored state version stops at startup with `… uses state version N; this release supports A through B`, exit status 1 on a standalone broker and 3 on a cluster node. It does not run [automatic recovery](cluster.md#automatic-recovery) and does not move, rewrite or discard the state. Start a release that supports the version, or restore the backup taken before the upgrade.

## Standalone broker

Stop the broker, replace the binary and start it ([systemd steps](#upgrade-or-roll-back-the-standalone-service)). The new release loads the `.mqx` file and saves it in its own state version from then on. Copy the file while the broker is stopped before a minor upgrade: once the new release has saved, the previous release no longer reads the file, and going back means restoring that copy.

## Upgrade or roll back the standalone service

Verify the new bundle and set `release` to a new release name. Stage the new binary without changing the running release:

```sh
sudo mkdir -m 0755 "/opt/mqextended/releases/$release" &&
sudo install -D -m 0755 "$bundle/bin/mqextended" "/opt/mqextended/releases/$release/bin/mqextended"
```

Keep the installed configuration and unit unless you are opting in to other changes.

Stop the service cleanly (`sudo systemctl stop mqextended.service`); check its journal for save errors before backing up `/etc/mqextended`, the unit and the contents of `/var/lib/mqextended`. Record the previous target of `/opt/mqextended/current` and keep that release. If the configuration or unit changes, install the new files and run `sudo systemctl daemon-reload` before starting the new release.

With the service stopped, point `current` to the new release:

```sh
sudo ln -s "releases/$release" /opt/mqextended/.current-next &&
sudo mv -T /opt/mqextended/.current-next /opt/mqextended/current
```

Start the service and check readiness and client traffic [as on first install](../install/linux.md#install-a-standalone-linux-service). The new release [loads the saved state](#standalone-broker); nothing needs converting. To roll back, stop it, keep a separate backup of the post-upgrade state, and switch `current` back using the previous release name. Restore the old configuration if it changed. A patch release keeps the state version, so the previous release starts on the current state. After a minor upgrade the previous release refuses the newer state and leaves the file untouched: restore the pre-upgrade state backup before starting it, which discards changes since the backup. Restore the old unit and run `sudo systemctl daemon-reload` if the unit changed.

## Rolling upgrade of a cluster

1. Check that every member is `Alive` in `/api/v1/mqx/cluster` and that `/api/v1/mqx/ready` returns `200` on each node.
2. Upgrade one node: stop it, install the new release and start it with the same configuration and data directory. Take followers first and the leader (`raft.leader`) last. On Kubernetes, [`helm upgrade`](../install/kubernetes.md#restart-and-upgrade) does this for every voter.
3. Wait until the node's `/api/v1/mqx/ready` returns `200` and the other nodes report it `Alive`, then take the next node.

The releases run together during the upgrade. Upgraded nodes keep writing the state version the cluster already uses, the **active** state version, so nodes that are not upgraded yet read everything in the log. When every voter and learner is `Alive` on a release that supports a newer state version, the cluster raises the active version by itself. The change takes effect at the same log position on every node and each node logs `Cluster state version activated`; it needs no setting and no restart. A member that is down or still runs the old release holds the active version back. [Remove it](cluster.md#changing-membership) if it will not return.

`/api/v1/mqx/cluster` reports the active version as `membership.state_version` and each member's supported range as `state_versions` (`[oldest, newest]`). The `mqx_raft_state_version` gauge reports the active version of each node.

Until the last member is upgraded, the active version has not changed: roll the upgraded nodes back to the previous release one at a time, the same way. After the active version has risen, the previous release refuses to start on that state. Going back then means stopping every node and restoring the [cold backup](backup-and-restore.md#cold-backup-and-restore) taken before the upgrade, which discards later changes. A cold backup needs every node stopped, so plan that downtime before the upgrade if you need a way back.

Finish an upgrade before you [change membership](cluster.md#changing-membership). A new node must run a release that supports the active state version; the cluster refuses a joiner that does not.

