# Backup and restore

Take a backup before an upgrade you may want to undo, and before risky maintenance. A backup is a copy made while the broker is stopped.

## Standalone broker

Stop the service and copy three things: `/etc/mqextended`, the systemd unit and the state directory `/var/lib/mqextended`. To restore, stop the service, put the copies back and start it. The [upgrade steps](upgrades.md#upgrade-or-roll-back-the-standalone-service) show where the backup fits.

If you use [storage encryption](storage-encryption.md), copy the envelope file together with the state and restore it to the same absolute path.

## Cold backup and restore

A cluster backup is cold: every node is stopped first. Copies taken from running nodes at different moments do not fit together.

1. Drain client traffic and stop **all** nodes. Make sure each process has exited cleanly before you take the first copy.
2. Copy every node's whole `cluster.data_dir` and label it with the node ID. Keep each node's broker JSON, the credential files it refers to, and its peer certificate and key in protected storage too. Preserve ownership and permissions. Write down the binary version and membership generation with the backup.
3. Restore the whole set on an isolated network, with the original cluster stopped or unreachable. Use the same binary version, node IDs and peer addresses. Put each directory back on the node with the same ID. Do not bootstrap an empty cluster, and do not run a restored voter while its original is running.
4. Keep client traffic away and start the restored nodes. Check that `/api/v1/mqx/cluster` shows the expected voters and a leader, and that `/api/v1/mqx/ready` returns `200` on each serving node. Check a retained message you know, and reconnect a test client that has a persistent session with clean start off: session present must be set and the expected queued messages must arrive. Then let production traffic in. Changes made after the backup are not recovered.
