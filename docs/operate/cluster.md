# Use a shared database

Start with one broker. Add a second if clients need to reconnect while the first is down. The brokers share the same database; they do not need a network connection to each other. The database must be writable. Use its primary endpoint, not a read replica.

## Configuration

Create a separate database for each deployment (a user schema on Oracle). By default, `schema_mode` is `auto`: the broker applies missing SQL on startup. It needs permission to create tables and, on PostgreSQL, the `mqextended` schema. If a DBA manages the database, [use manual mode](#apply-the-sql-yourself).

Allow three database connections per broker: one for the journal, one for lease renewal and one for MQTT rows. Allow extra connections for rolling upgrades and `--check-schema`.

On PostgreSQL, the journal connection reuses query plans and uses LZ4 compression for large records when the server supports it. Explicit `plan_cache_mode` and `default_toast_compression` settings take precedence. The broker does not change database-wide defaults.

Put the connection details in a file readable only by the broker. For `/etc/mqextended/database.conf`, choose **one** line:

| `engine` | File contents |
| --- | --- |
| `postgresql` (default) | `host=db.example.org port=5432 dbname=mqtt user=mqx password='replace-me'` |
| `mysql` | `mysql://mqx:replace-me@db.example.org:3306/mqtt` |
| `mariadb` | `mariadb://mqx:replace-me@db.example.org:3306/mqtt` |
| `oracle` | `oracle://mqx:replace-me@db.example.org:2484/MQTTPDB` |

Use URL encoding for special characters in URL credentials. PostgreSQL also accepts a `postgresql://` URL. Remote connections require TLS. For password authentication on a Unix socket or a loopback IP only, PostgreSQL accepts `sslmode=disable`; append `?sslmode=disable` to a URL for local tests.

In the broker JSON, choose the matching engine. For example:

```json
{
  "shared_database": {
    "engine": "mysql",
    "node_id": 1,
    "connection_file": "/etc/mqextended/database.conf",
    "cafile": "/etc/mqextended/db-ca.pem"
  },
  "listeners": [{"host": "127.0.0.1", "port": 1883, "listener_allow_anonymous": true}]
}
```

Omit `cafile` for a CA trusted by the system. Oracle uses a native Linux build, Oracle Client libraries (Instant Client Basic) on the loader path and Oracle Net TLS configuration via `TNS_ADMIN`, not `cafile`. The URL path is a service name. A static musl executable cannot load Oracle Client.

`mqextended --test-config -c /etc/mqextended/mqextended.json` checks the settings and connection file without logging in. Start the service to check authentication and permissions. Restart after changing database settings or credentials.

Without `shared_database`, the defaults are PostgreSQL, node ID `1` and `/etc/mqextended/database.conf`. A missing file or unavailable database stops startup. For a local broker without SQL, use `"standalone": true`. To save its state between runs, also set `"persistence": true`.

## Apply the SQL yourself

Use this on RDS or any installation where the broker must not create tables. The DBA and broker can use different accounts. IAM controls login, not SQL permissions.

1. Set `"schema_mode": "manual"` inside `shared_database` on **every** broker. For Helm, set `database.schemaMode: manual`.
2. For a new database, give the DBA the numbered scripts for [PostgreSQL](../../sql/postgresql/), [MySQL and MariaDB](../../sql/mysql/) or [Oracle](../../sql/oracle/) from the **target release**. The Linux bundle has the same directories under `share/mqextended/sql/` and the image under `/usr/share/mqextended/sql/`. To export the SQL without a login, run:

   ```sh
   mqextended --print-schema postgresql > mqextended.sql
   ```

   Use `postgresql`, `mysql`, `mariadb` or `oracle`. On a fresh database, run all scripts in number order in a dedicated session. Stop on the first error. For example: `psql -X -v ON_ERROR_STOP=1 -d mqtt -f mqextended.sql`. For Oracle, run each block including its final `/` in SQL*Plus. For an upgrade, [apply only missing files](upgrades.md#before-you-upgrade).

3. Give the broker read access to the migration history and read/write access to the broker tables. For PostgreSQL, with an existing login `mqx`:

   ```sql
   GRANT USAGE ON SCHEMA mqextended TO mqx;
   GRANT SELECT ON mqextended.schema_migrations TO mqx;
   GRANT SELECT, INSERT, UPDATE, DELETE ON
       mqextended.head, mqextended.journal, mqextended.journal_lanes,
       mqextended.nodes, mqextended.mqtt_state,
       mqextended.sessions, mqextended.subscriptions, mqextended.messages,
       mqextended.retained_messages, mqextended.deliveries TO mqx;
   ```

   MySQL, MariaDB and Oracle use `mqextended_` instead of `mqextended.`. Grant the same privileges. On Oracle, make the table names resolve in the broker session, for example with private synonyms. The broker needs no `CREATE`, `ALTER` or `DROP` grants in manual mode.

4. Run the check with the broker's credentials before starting it:

   ```sh
   mqextended --check-schema -c /etc/mqextended/mqextended.json
   ```

   This connects and checks the migration history and required columns without changing the database, even in `auto` mode. It does not test write permissions. Missing SQL, an unsupported version or inaccessible tables stop startup before the broker registers a node or writes messages.

## Inspect MQTT data

Use read-only queries. The coordinator updates these tables in the background, normally once per second. The newest commits may still be in the journal. Journal positions can have gaps. To count commands waiting for the MQTT tables, add `head.written` to the sum of `journal_lanes.written` and subtract `mqtt_state.applied_count`.

PostgreSQL examples:

```sql
SELECT h.written + COALESCE((SELECT sum(written) FROM mqextended.journal_lanes), 0)
       - s.applied_count AS pending_commands
FROM mqextended.head h CROSS JOIN mqextended.mqtt_state s;

SELECT s.client_id, s.owner_node, f.topic_filter, f.qos
FROM mqextended.sessions s
LEFT JOIN mqextended.subscriptions f USING (client_key)
ORDER BY s.client_id, f.sub_order;

SELECT r.topic, m.qos, octet_length(m.payload) AS payload_bytes
FROM mqextended.retained_messages r
JOIN mqextended.messages m USING (message_key);

SELECT s.client_id, d.queue_kind, d.packet_id, d.qos, d.phase, m.topic
FROM mqextended.deliveries d
JOIN mqextended.sessions s USING (client_key)
LEFT JOIN mqextended.messages m USING (message_key)
ORDER BY s.client_id, d.seq_no;
```

`owner_node = 0` means the client is offline. A delivery can keep its packet ID after the payload expires. Do not edit rows or truncate the journal to clear messages. Use MQTT operations instead.

## AWS

For RDS PostgreSQL, MySQL and MariaDB, enable [IAM database authentication](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html), configure the database user for it, and grant the broker role `rds-db:connect` for that user and DB resource ID. Use the actual RDS hostname, not a DNS alias. Put **no password** in the connection file:

```text
host=example.abcdefghijkl.us-east-1.rds.amazonaws.com port=5432 dbname=mqtt user=mqx
```

```json
{
  "shared_database": {
    "engine": "postgresql",
    "node_id": 1,
    "connection_file": "/etc/mqextended/database.conf",
    "auth": "iam",
    "region": "us-east-1",
    "cafile": "/etc/mqextended/rds-ca.pem"
  }
}
```

Use the [RDS CA bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html). For MySQL or MariaDB the file is a URL such as `mysql://mqx@hostname:3306/mqtt`. The broker signs a fresh 15-minute token when it connects. Expiry does not end a running session. The AWS SDK obtains credentials from the environment or workload role, including EC2 instance profiles and EKS Pod Identity or IRSA. Set `region` or provide the AWS region through the SDK.

**RDS for Oracle does not support IAM database login.** Use `"auth": "secrets_manager"` and `"secret_id": "mqx/database"` instead. The IAM role needs `secretsmanager:GetSecretValue` and, for a customer-managed encryption key, `kms:Decrypt`. Store a JSON secret with `username` and `password`; the username must match `oracle://mqx@hostname:2484/MQTTPDB`. This option also works on the other engines. The database login still uses the password. Credentials are fetched on connection, not on every publish.

## Add or remove a broker

1. Copy the broker settings and point them at the same database. Give each broker a different positive `node_id`. Use the same MQTT limits, security policies and IoT namespace.
2. Check [readiness](monitoring.md#cluster-status) and send a test message between clients on different brokers before routing traffic.
3. To remove a broker, drain its connections and stop it. No other broker needs a configuration change. After a crash, wait for the six-second lease to expire before reusing its ID.

## Failure and recovery

A broker must keep its database lease to accept work. Another broker can take over a session after a client reconnects. The database orders writes from all brokers. The active broker with the lowest ID coordinates periodic work such as `$SYS` updates. One broker can continue alone while the database is available.

If database access is lost, the broker stops serving. After restart it reads the MQTT tables and replays newer journal entries. Each broker keeps a working copy in memory. Protect the database and backups as you would MQTT payloads and credentials. On MySQL and MariaDB, size `max_allowed_packet` for the largest message, command batch or extension record.

For existing Mosquitto state see [import](../install/migrate-from-mosquitto.md#5-carry-state-over). An older cluster data directory is not a database backup and cannot be opened by this mode.
