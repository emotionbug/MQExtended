# Backup and restore

Back up your broker's state, configuration and credentials before an upgrade you may need to undo or before risky maintenance. For a cluster, take a cold backup: stop every node before copying any data.

## Standalone broker

Stop the service and copy `/etc/mqextended`, the systemd unit and the state directory, as in the [standalone upgrade procedure](upgrades.md#upgrade-or-roll-back-the-standalone-service). The broker [saves its `.mqx` file atomically](../internals/data-model.md#on-disk-layout). If you use [storage encryption](storage-encryption.md), back up the envelope file with the state and restore it to the same absolute path.

## Cold backup and restore

Follow these steps to back up and restore a cluster.

1. Drain client traffic and stop **all** nodes. Confirm each process has exited successfully before taking the first copy. Independent copies of live WALs are not a cluster backup.
2. Back up every node's entire `cluster.data_dir`, indexed by its node ID. Keep its broker JSON, referenced credential files and matching peer certificate/key in protected storage as well. Preserve ownership and permissions. Record the binary version and membership generation with the backup.
3. Restore the set to an isolated network, with the original cluster stopped or unreachable. Use the same binary version, IDs and configured peer addresses. Restore each directory only to its original ID; do not bootstrap an empty cluster or run a restored voter concurrently with its original.
4. With client traffic still drained, start the restored nodes. Check that `/api/v1/mqx/cluster` reports the expected voters and leader, and `/api/v1/mqx/ready` returns `200` on each serving node. Check a known retained payload and reconnect a test persistent client with clean start disabled: verify session-present and the expected queued messages before routing production traffic. Changes made after the backup are not recovered.

