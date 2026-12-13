# Backup and restore

Back up the store your broker actually uses. The default Linux installation and the Helm chart use SQL. A copy of a broker's working directory or Pod is **not** a backup of that database.

| Mode | MQTT state to back up |
| --- | --- |
| Shared database, even with one broker | The entire broker database or Oracle schema at one point in time |
| `standalone: true`, `persistence: true` | The native `.mqx` file and, if encrypted, its wrapped data key |
| `standalone: true`, persistence off | No saved MQTT state to restore |

For every mode, keep the matching binary or image tag, broker settings, service unit and drop-ins or Helm values, and protected copies of the credentials and policy files they reference. Include TLS keys, Dynamic Security and any IoT configuration. Store secrets and backups with restricted access.

## Cold backup and restore

Use the database service's consistent backup or point-in-time recovery tools for SQL storage. Include [all broker tables](../reference/database.md#table-guide). MQTT rows can lag behind acknowledged writes; restoring those rows without the matching journal can lose messages or prevent startup.

1. For a cold backup, drain client traffic, stop **all** brokers and confirm clean shutdown. Take a database backup and record the recovery point. For online backups, use a database-wide consistent recovery point.
2. To restore, isolate the destination and keep all brokers stopped. Restore the complete database and matching configuration. Never let the old and restored deployments serve the same clients at once.
3. With the matching build and broker login, [check the schema](../reference/database.md#4-verify-as-the-broker). If the backup contains active leases, allow them to expire; do not delete node or journal rows.
4. Start one broker. Check [readiness](monitoring.md), a known retained value and a persistent session. Confirm a test publish works. Start the remaining brokers before routing normal traffic.

A restore discards later changes. Previously consumed messages can be delivered again. Check application state before reopening traffic.

## Standalone broker

To save local MQTT state with the bundled Linux service, remove `shared_database` and use these root settings alongside your listeners:

```json
{
  "standalone": true,
  "persistence": true,
  "persistence_location": "/var/lib/mqextended",
  "persistence_file": "mosquitto.db"
}
```

MQExtended writes `/var/lib/mqextended/mosquitto.db.mqx`. The unsuffixed `mosquitto.db` is only a [Mosquitto import source](../install/migrate-from-mosquitto.md#5-carry-state-over). If you set a different path, append `.mqx` to that path instead.

1. Stop the broker cleanly. Check for a failed final save before copying the state directory. For systemd include `/etc/mqextended`, the unit and its drop-ins. Preserve ownership and permissions.
2. If using [storage encryption](storage-encryption.md#keys-and-backups), save the envelope alongside the backup. Restore it at the same absolute path with access to the same KMS key.
3. Restore into an isolated, stopped deployment using the matching build. Restore the native file, not an old import source. Check logs and retained and queued messages after start.

### Save failures and corruption

An autosave failure retries after one second, doubling the delay up to 60 seconds. A reload resets the delay. Manual and shutdown saves do not wait for the retry. A failed final save returns a nonzero exit status.

With `auto_recover` on, the broker can move a recognizable corrupt plaintext file aside and start empty. Set `"auto_recover": false` if you need startup to stop instead. Unknown native formats and encrypted authentication failures stop startup either way. See [recovery limits](../reference/mosquitto-compatibility.md#deliberate-deviations).

Do not remove the native file to retry a restore. If it is missing the broker can import a stale `mosquitto.db` again. A `.mqx.discarded` marker prevents that fallback after automatic recovery.
