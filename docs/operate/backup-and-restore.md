# Backup and restore

Back up credentials and configuration separately from broker state.

## Standalone broker

Stop the service and copy three things: `/etc/mqextended`, the systemd unit and the state directory `/var/lib/mqextended`. To restore, stop the service, put the copies back and start it. The [upgrade steps](upgrades.md#upgrade-or-roll-back-the-standalone-service) show where the backup fits.

If you use [storage encryption](storage-encryption.md), copy the envelope file together with the state and restore it to the same absolute path.

## Cold backup and restore

For SQL storage, back up the entire broker database or Oracle schema as one consistent unit, including the MQTT tables, journal and leases. Use the database service's backup and point-in-time recovery tools, not a copy of a broker's filesystem.

For a cold backup, stop all brokers, then take the database backup. To restore, keep all brokers stopped, restore the database and matching configuration, and start one broker. Check its readiness and a known persistent session before starting the others. Do not run the old and restored deployments against the same clients simultaneously.
