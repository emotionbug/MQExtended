# Database schema and SQL for DBAs

Use this page to install the broker tables yourself or inspect a running database. For credentials and TLS see [database setup](../operate/cluster.md). The current SQL schema is **version 1**. The [broker state version](../operate/upgrades.md#state-versions) is a separate check.

## Apply the SQL yourself

Set `shared_database.schema_mode` to `manual` on every broker, or `database.schemaMode: manual` in Helm. The broker then validates the schema at startup without running DDL. Keep the DBA credentials out of the broker configuration.

### 1. Get the scripts for the target build

| Engine | Initial script | Table names |
| --- | --- | --- |
| PostgreSQL | [sql/postgresql/001_initial.sql](../../sql/postgresql/001_initial.sql) | `mqextended.sessions`, etc. |
| MySQL and MariaDB | [sql/mysql/001_initial.sql](../../sql/mysql/001_initial.sql) | `mqextended_sessions`, etc. |
| Oracle Database 19c or later | [sql/oracle/001_initial.sql](../../sql/oracle/001_initial.sql) | `mqextended_sessions`, etc. in the broker's schema |

The Linux bundle includes `share/mqextended/sql/`. The container image includes `/usr/share/mqextended/sql/`. You can also export the full SQL from the target binary without a database login:

```sh
mqextended --print-schema postgresql > mqextended.sql
```

Use `postgresql`, `mysql`, `mariadb` or `oracle`. MySQL and MariaDB share the same script.

### 2. Install in a dedicated session

For a **new database**, run the numbered files in order, or run the full export once. Stop on the first error. For example, as the PostgreSQL database owner:

```sh
psql -X -v ON_ERROR_STOP=1 -d mqtt -f mqextended.sql
```

For Oracle, run the complete PL/SQL block including its closing `/` in SQL*Plus. For an **existing database**, check its history and the [upgrade procedure](../operate/upgrades.md#before-you-upgrade) first. Do not edit version rows, replay a fresh-install export as an upgrade or use a version number to repair missing columns.

### 3. Grant the broker access

For PostgreSQL, replace `mqx` with the existing broker login:

```sql
GRANT USAGE ON SCHEMA mqextended TO mqx;
GRANT SELECT ON mqextended.schema_migrations TO mqx;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    mqextended.head, mqextended.journal, mqextended.journal_lanes,
    mqextended.nodes, mqextended.mqtt_state,
    mqextended.sessions, mqextended.subscriptions, mqextended.messages,
    mqextended.retained_messages, mqextended.deliveries TO mqx;
```

On MySQL, MariaDB and Oracle, grant the same table privileges using the `mqextended_` prefix. If the Oracle login does not own the tables, make the unqualified names resolve in that session, for example with private synonyms. The login does not need `CREATE`, `ALTER` or `DROP` in manual mode.

### 4. Verify as the broker

```sh
mqextended --check-schema -c /etc/mqextended/mqextended.json
```

Expect `SQL schema version 1 is ready.` The check connects using the configured login. It checks consecutive migration versions, access to the required columns and the initial `mqtt_state` row. It does **not** install missing SQL, register a broker, check write privileges or replay the journal. Start one broker and verify a publish before scaling out.

## Table guide

The broker owns all 11 tables. Use read-only queries for inspection. To change sessions, subscriptions or retained messages, use MQTT rather than editing rows.

| Table | Contents |
| --- | --- |
| `schema_migrations` | Installed SQL versions and installation times |
| `head` | Broker state version, shared settings and the position and count for serialized writes |
| `journal_lanes` | Positions and entry counts for parallel writers; these rows can outlive brokers |
| `journal` | Ordered changes still needed for recovery or by another broker; not a permanent message archive |
| `nodes` | Broker IDs, leases, applied positions and telemetry samples |
| `mqtt_state` | Position and count covered by the MQTT tables, plus runtime, security, telemetry and AWS IoT data |
| `sessions` | Client ID, current owner, session generation, expiry and reconnect information |
| `subscriptions` | Topic filters and options. For a shared filter, `sub_order` identifies the group and the member with the lowest `rotation_order` receives the next match. Other filters have `rotation_order = 0`. |
| `messages` | Stored publications, including payload and properties. Several rows in other tables can reference the same message. |
| `retained_messages` | Retained topic, replay order and message reference |
| `deliveries` | Queued and in-flight messages, incoming QoS 2 state and pending access checks |

## Inspect MQTT data

These examples use PostgreSQL. The coordinator normally updates MQTT rows once a second. A client may already have received an acknowledgement for a change not yet visible here. Use a consistent database snapshot if you need several queries to agree.

**Installed schema and active leases:**

```sql
SELECT version, applied_at FROM mqextended.schema_migrations ORDER BY version;
SELECT id, expires, applied FROM mqextended.nodes
WHERE expires > CURRENT_TIMESTAMP ORDER BY id;
```

**Journal entries not yet reflected in the MQTT tables:** count entries, not positions. Positions can jump, and a single entry can contain many MQTT operations. Counting all rows in `journal` also includes entries kept for slower brokers.

```sql
SELECT h.written + COALESCE((SELECT sum(written) FROM mqextended.journal_lanes), 0)
       - s.applied_count AS pending_entries
FROM mqextended.head h CROSS JOIN mqextended.mqtt_state s;
```

**Sessions and subscriptions:** `owner_node = 0` means offline.

```sql
SELECT s.client_id, s.owner_node, f.topic_filter, f.qos
FROM mqextended.sessions s
LEFT JOIN mqextended.subscriptions f USING (client_key)
ORDER BY s.client_id, f.sub_order;
```

**Retained payload sizes and pending deliveries:** a delivery can keep its packet ID after the payload expires, so use a left join for its message.

```sql
SELECT r.topic, m.qos, octet_length(m.payload) AS payload_bytes
FROM mqextended.retained_messages r
JOIN mqextended.messages m USING (message_key);

SELECT s.client_id, d.queue_kind, d.packet_id, d.qos, d.phase, m.topic
FROM mqextended.deliveries d
JOIN mqextended.sessions s USING (client_key)
LEFT JOIN mqextended.messages m USING (message_key)
ORDER BY s.client_id, d.seq_no;
```

Back up [all tables together](../operate/backup-and-restore.md#cold-backup-and-restore), including the journal and migration history.
