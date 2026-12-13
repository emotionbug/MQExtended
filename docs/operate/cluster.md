# Connect brokers to a shared database

Use one writable database per deployment, even for a single broker. Use the primary endpoint, not a read replica. Brokers do not need connections to one another. For a broker without SQL, use [standalone mode](../overview.md#one-broker-without-sql).

## Prepare the database

Create the database and a broker login. Allow **three connections per broker** for journal traffic, lease renewal and MQTT table updates. Allow extra connections for checks and overlapping deployments.

Use a dedicated schema on **Oracle Database 19c or later**. Startup and `--check-schema` both reject older servers before running any setup SQL.

Choose who installs the tables:

| Who runs the SQL | Broker JSON | Helm value | Before first start |
| --- | --- | --- | --- |
| Broker (default) | `"schema_mode": "auto"` | `database.schemaMode: auto` | Allow the broker to create tables and indexes, and the `mqextended` schema on PostgreSQL. |
| DBA | `"schema_mode": "manual"` | `database.schemaMode: manual` | [Apply the SQL and grant access](../reference/database.md#apply-the-sql-yourself). Set manual mode on **every** broker. |

AWS IAM controls login, not SQL privileges. Either installation method works with [AWS authentication](#aws).

## Configuration

Create a connection file readable only by the service and its administrators. Use one line matching the `engine` in the broker JSON. These examples use password authentication; replace the host, database, user and password.

| `engine` | `database.conf` |
| --- | --- |
| `postgresql` | `host=db.example.org port=5432 dbname=mqtt user=mqx password='replace-me'` |
| `mysql` | `mysql://mqx:replace-me@db.example.org:3306/mqtt` |
| `mariadb` | `mariadb://mqx:replace-me@db.example.org:3306/mqtt` |
| `oracle` | `oracle://mqx:replace-me@db.example.org:2484/MQTTPDB` |

Percent-encode reserved characters in URL credentials. PostgreSQL also accepts a `postgresql://` URL. For MySQL and MariaDB, size `max_allowed_packet` for the largest message, batch or extension record.

Remote connections require TLS. For a private CA, set `shared_database.cafile` to a PEM bundle. Omit it if the system trusts the CA. Oracle uses the service name in the URL and an Oracle Net wallet via `TNS_ADMIN`, **not** `cafile`. Use a native build with Oracle Client on the library path; static musl builds cannot load it.

For local tests only, password authentication allows `sslmode=disable` with a loopback **IP** or a PostgreSQL Unix socket and no `cafile`. Append `?sslmode=disable` to a URL. `localhost` is not a loopback IP literal.

### Broker JSON

This complete example matches the PostgreSQL line above and the [Linux bundle](../install/linux.md). The listener is anonymous and local. Use [authentication and TLS](configuration.md#client-access) before opening it to the network.

```json
{
  "shared_database": {
    "engine": "postgresql",
    "schema_mode": "auto",
    "node_id": 1,
    "connection_file": "/etc/mqextended/database.conf"
  },
  "listeners": [
    {"host": "127.0.0.1", "port": 1883, "listener_allow_anonymous": true}
  ]
}
```

If you omit `shared_database`, the broker uses the database settings shown above. If you supply the object, include both `node_id` and `connection_file`. The [Helm chart](../install/kubernetes.md) generates both; supply the file as a Secret instead.

## AWS

Use the broker's workload role, for example an EC2 instance profile, EKS Pod Identity or IRSA. Set `region` under `shared_database` or supply the region through the AWS SDK, for example `AWS_REGION`. Both AWS methods require TLS, a username and **no password in the connection file**. The broker obtains credentials when it connects.

### RDS IAM: PostgreSQL, MySQL and MariaDB

1. Enable [IAM database authentication](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html) on RDS and configure the database user for it. Grant the role `rds-db:connect` for that user and DB resource ID.
2. Use the actual RDS DNS endpoint, not an IP or DNS alias. For PostgreSQL, use a single host with no `hostaddr`:

   ```text
   host=example.abcdefghijkl.us-east-1.rds.amazonaws.com port=5432 dbname=mqtt user=mqx
   ```

   For MySQL or MariaDB use a URL such as `mysql://mqx@hostname:3306/mqtt` with the RDS hostname.

3. Replace the database object in your broker JSON. This example uses the [RDS CA bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html) and a DBA-managed schema:

   ```json
   {
     "shared_database": {
       "engine": "postgresql",
       "node_id": 1,
       "connection_file": "/etc/mqextended/database.conf",
       "schema_mode": "manual",
       "auth": "iam",
       "region": "us-east-1",
       "cafile": "/etc/mqextended/rds-ca.pem"
     }
   }
   ```

A new connection gets a signed token valid for 15 minutes. Expiry does not close an established connection.

### Secrets Manager: all four engines

RDS for Oracle does not support IAM database login. Use `"auth": "secrets_manager"` and `"secret_id": "mqx/database"` to fetch a database password. Grant the role `secretsmanager:GetSecretValue` and, for a customer-managed key, `kms:Decrypt`.

Store a JSON `SecretString` with `username` and a nonempty `password`. The username must match the connection file, for example `oracle://mqx@hostname:2484/MQTTPDB`. The database still authenticates the password. Do not set `secret_id` for other authentication methods.

## Check the connection

Run as an account with access to the same files and AWS credentials as the broker. Use the installed binary's full path if it is not on `PATH`.

```sh
mqextended --test-config -c /etc/mqextended/mqextended.json
mqextended --check-schema -c /etc/mqextended/mqextended.json
```

- `--test-config` reads the JSON, connection file and configured database CA. It does not contact the database or AWS.
- `--check-schema` connects and checks the installed schema without installing it. **On an empty database in auto mode, start the first broker before running this check.** In manual mode, run it after the DBA install and before startup. It does not test write access.
- Start one broker. Check [readiness](monitoring.md) and publish a test message. Restart after changing the connection file, database credentials or `shared_database` settings.

## Add or remove a broker

1. Point the new broker at the same database. Use a unique positive `node_id`, the same [shared settings](configuration.md#shared-settings), compatible security policies and the same IoT namespace. If using [Dynamic Security](../security/dynamic-security.md#in-a-cluster), initialize the policy before adding brokers.
2. Connect a subscriber to one broker and publish to it through the other. Route traffic only after the new broker is ready and the subscriber receives the message.
3. To remove a broker, drain it from the load balancer and stop it. Other brokers need no membership change. A stopped broker's existing clients must reconnect.

## Failure and recovery

Each broker renews its node ID in the database. The active broker with the lowest ID coordinates periodic work; all brokers handle writes. A broker that loses its lease stops serving. A supervisor must restart it. One broker can continue alone if it can reach the database.

| Symptom | What to check |
| --- | --- |
| `shared_database.node_id already in use` | Check for two running brokers with the same ID. After a crash allow six seconds from the last renewal for the old lease to expire. Do not delete the lease. |
| SQL schema missing or inaccessible | Check the selected database, login, [migration history and grants](../reference/database.md). |
| `shared database state version or broker settings differ` | Compare the build and [settings stored at first start](configuration.md#shared-settings). Restarting every broker with different settings does not rewrite them. |
| Database timeouts or repeated restarts | Check the writable endpoint, TLS, connection limits, lock waits and commit latency. A successful schema check alone does not prove writes work. |
| `gap in shared database journal` | Stop the rollout. Verify the database was restored as one unit. Do not renumber or delete rows; [restore a consistent backup](backup-and-restore.md#cold-backup-and-restore). |

For the difference between a normal jump in journal positions and missing data, see [how recovery works](../internals/data-model.md#recovery).
