# Authentication plugins

Use the **full build** for the two external authentication plugins below. They check MQTT clients, not the broker's [SQL login](../operate/cluster.md). For local users, the lite build also supports [password and ACL files](../operate/configuration.md#client-access) and [Dynamic Security](dynamic-security.md).

- [mosquitto-auth-plug](https://github.com/jpmens/mosquitto-auth-plug) (`auth-plug.so`). The [emotionbug fork](https://github.com/emotionbug/mosquitto-auth-plug) is the same code as the upstream's last commit.
- [mosquitto-go-auth](https://github.com/iegomez/mosquitto-go-auth) (`go-auth.so`), at its final commit `20ee931`.

Both are Rust implementations. `path` selects a built-in plugin by filename. MQExtended does not load a C library.

MQExtended also provides [`mqext_kms.so`](kms-signed-connect.md), an opt-in plugin for self-hosted brokers. It is not a Mosquitto compatibility plugin.

## Enabling a plugin

Declare the plugin in the [broker JSON](../operate/configuration.md). This example applies `auth-plug` to all listeners; add the declaration to your existing configuration:

```json
{
  "plugins": [
    {
      "path": "auth-plug.so",
      "options": {
        "backends": "http",
        "http_ip": "127.0.0.1",
        "http_getuser_uri": "/getuser",
        "http_superuser_uri": "/superuser",
        "http_aclcheck_uri": "/acl"
      }
    }
  ]
}
```

- MQExtended recognizes the two compatibility plugins by filename (`auth-plug` or `go-auth`, with `.so`, `.dylib` or `.dll`). It doesn't open the file.
- For listener-only scope, put the object in that listener's `plugins` array. To share a declaration between selected listeners, give it a `name` at the root and list that name in each listener's `plugins` array.
- On migration, remove the Mosquitto `auth_opt_` or `plugin_opt_` prefix from each option key. All plugin option values are strings, even where the plugin interprets them as booleans or numbers. The formats of password files, ACL files and other data that plugins read do not change.
- When the plugin object's `deny_special_chars` is `true` (the default), a client whose username or client id contains `+`, `#` or `/` is denied every ACL check before the plugin is asked.
- A back-end that can't initialize stops the broker with exit status 1 and the plugin's own fatal log line, as the original plugin does.
- SIGHUP doesn't reread the plugin options. The two compatibility plugins authenticate connected clients again, as Mosquitto does; [`mqext_kms.so`](kms-signed-connect.md) doesn't.

## Combining a plugin with other security

On one listener, a compatibility plugin can run alone or before the `password_file` and `acl_file` options. The plugin answers first, and the files decide whatever it leaves open.

MQExtended refuses these combinations at startup:

- a plugin together with Dynamic Security;
- a plugin together with the `mosquitto_password_file` or `mosquitto_acl_file` plugins (use the `password_file` and `acl_file` options instead);
- two auth plugins on one listener.

In each of these cases the outcome depends on callback order across plugin kinds, which MQExtended doesn't model.

## What both plugins share

- SUBSCRIBE is checked with access 4, delivery with 1 (read), PUBLISH and a will with 2 (write). UNSUBSCRIBE never reaches the plugin.
- The broker gives each external authentication or authorization callback at most 60 seconds. A timeout is a back-end error, not a cached denial. Network back-ends also apply their own operation deadlines, and a check waits at most 60 seconds for a shared LDAP, SQLite, PostgreSQL, MySQL, Redis or Memcached connection.
- go-auth verifies at most four password hashes at a time, on blocking threads rather than the network threads. Its Redis cluster client refreshes the topology within one 60-second budget across all candidate nodes and rejects overlapping slot ranges.
- When a back-end fails (an HTTP 5xx or a lost database connection, for example):
  - CONNECT: the connection closes without a CONNACK.
  - PUBLISH: the connection closes without an acknowledgement.
  - SUBSCRIBE: the filters before the failing one stay subscribed and the connection closes.
  - Retained replay: the replay stops and no SUBACK is sent, but the connection stays open.
  - Delivery or will: the message is dropped.
- Back-end calls don't block the broker. In Mosquitto every client waits while the plugin waits for its back-end. Here only the message being checked waits, so a delivery can arrive after the publisher's acknowledgement. Each subscriber still receives messages in order.
- A retained message the serving node couldn't foresee when the SUBSCRIBE arrived is checked after the SUBACK. A back-end error then drops only that message.
- The HTTP API asks the plugin directly from the node that serves the request, without the shared ACL cache. The [HTTP request deadline](../operate/monitoring.md#http-api) applies.
- A standalone broker with `persistence` enabled doesn't save deliveries that are waiting for a verdict, or cached verdicts.
- The C plugin's memory errors and the Go plugin's panics are not reproduced. Input that would overflow or crash the original gets a defined result instead.

Each plugin's in-process authentication cache holds at most 65,536 entries. Entries expire by elapsed time, so a wall-clock step does not extend them. The broker's separate ACL verdict cache uses broker timestamps, not these local timers or entry limits.

After an LDAP transport failure the back-end opens a new service connection and binds it again. PostgreSQL and MySQL reconnect for later checks after a connection failure. PostgreSQL in either plugin and MySQL in `auth-plug` reread configured TLS files when they reconnect. Restart to load replacement TLS material for go-auth's MySQL pool.

### SQL query plans

The SQL is yours: the broker doesn't own the schema, rewrite queries, or create indexes on startup. Check the actual login, superuser and ACL queries with representative bind values, including a miss. For example, `SELECT topic FROM acl WHERE name = ? AND acc = ?` can use an index on `acl(name, acc)`; `SELECT hash FROM users WHERE name = ?` can use one on `users(name)`. On SQLite, inspect `EXPLAIN QUERY PLAN` for `SEARCH ... USING INDEX` rather than `SCAN`; on PostgreSQL or MySQL use `EXPLAIN`. Keep the original row order and multiplicity. In particular, don't add `LIMIT 1` to a go-auth ACL query: a later invalid row must invalidate an earlier grant.

An index avoids reading other users' rows; it doesn't avoid the checks for the current user. With caching off, a retained wildcard can require a read check per matching topic and a write check for each original publisher. Network round trips and that user's ACL result size still count.

## mosquitto-auth-plug

- All back-ends are available: `files`, `cdb`, `sqlite`, `redis`, `memcached`, `postgres`, `mysql`, `ldap`, `http`, `jwt` and `mongo`. The `psk` back-end fails to load, as in the plugin's stock build, which leaves it out.
- Password hashes use the stock build's format, `PBKDF2$<digest>$<iterations>$<salt>$<key>`, as the plugin's `np` tool writes them. Hashes from builds compiled with `SUPPORT_DJANGO_HASHERS` or `RAW_SALT` don't verify.
- A back-end that can't initialize prints the plugin's `|-- … *** ABORT.` lines.

### Behaviour clients see

The port keeps what clients observe through Mosquitto's wrapper, including the quirks:

- **A denial only abstains.** Built against Mosquitto 1.4.9 or newer, the plugin reports both "deny" and "no answer" as deferral (`auth-plug.c`, `MOSQ_DENY_AUTH`). A configured `password_file` or `acl_file` then decides. Without one, the client gets what it gets when every check abstains: a refused CONNECT or a denied publish, subscription or delivery.
- **Anonymous clients get no plugin ACL.** The plugin only knows clients that logged in with a non-empty username and password, or that presented a client certificate. For any other client it abstains before applying `anonusername`. An anonymous client therefore gets only what `acl_file` grants.
- **`%c` is not the client id.** For a client that logged in with a password, the plugin substitutes the literal text `client id not available` for `%c` in ACL patterns and queries. Certificate clients get their real client id.
- **SUBSCRIBE needs another grant.** Back-ends that only know read (1) and write (2) never grant access 4: `files` rules, and Mongo `r` and `w` entries. A subscription then succeeds only if another check allows it; `acl_file` allows every SUBSCRIBE.
- **Retained messages and `check_retain_source`.** With `check_retain_source` enabled (Mosquitto's default), a retained message is checked again for its publisher before it is sent to a new subscriber. That check carries no credentials, so the plugin abstains. Unless `acl_file` grants the publisher write access, retained messages from plugin-authenticated publishers are not sent to new subscribers.
- **Superusers and back-end order** follow the plugin. Every back-end's superuser check runs before any ACL check, and any configured back-end can authorize a client, not only the one that authenticated it.

### Differences from the C plugin

- Options and `files` rules belong to one plugin instance. In the C plugin they are process-global, so two instances overwrite each other.
- The client identity comes from the connection, not from a table of C client pointers. The C plugin can hand a disconnected client's identity to a new client that reuses its memory.
- The broker, not the plugin, holds the ACL cache. Cache-hit and cleanup log lines differ, and an entry still expires at the end of the same second.
- Passwords, JWT tokens, cache digests and environment values are redacted in the plugin's log lines. HTTP response bodies are not printed.
- HTTP and JWT speak HTTP/1.1 over OpenSSL directly. libcurl's proxy environment variables and HTTP/2 are not used.
- Redis speaks RESP2 only. A `%` in a username or topic is literal, not a hiredis format directive.
- memcached rejects keys that are invalid in its text protocol, and gives up on an operation after 5 seconds.
- MySQL: a non-empty `ssl_cipher` with `ssl_enabled` set to `"true"` fails loading.
- PostgreSQL doesn't read `.pgpass` or service files and has no GSSAPI. `PGSSLROOTCERT=system` fails loading.
- LDAP: a failed search fails that one check instead of exiting the broker. Referrals are not followed.
- CDB is read once at startup, and a malformed file fails loading.
- SQLite uses the current statement API, so the retries on a locked database can differ.

## mosquitto-go-auth

- Back-ends: `files`, `http`, `jwt` (modes `remote`, `local` and `files`), `postgres`, `mysql`, `sqlite`, `redis` (standalone and cluster), `mongo`, `ldap` and `grpc`.
- The `js` back-end, `jwt_mode js` and the `plugin` back-end (custom Go shared objects) fail loading with a message saying MQExtended doesn't support them. They run JavaScript or Go code inside the plugin.
- Hashes: `pbkdf2` (both `PBKDF2$…` and `$pbkdf2-sha512$…`), `bcrypt` and `argon2id`, with global `hasher_*` options or `<backend>_hasher` per back-end, as the plugin's `pw` tool writes them.
- `backends`, `<backend>_register`, `disable_superuser`, `check_prefix`/`prefixes`/`strip_prefix`, `exhaust_backend_first`, `retry_count` and `use_clientid_as_username` work as in the plugin.
- The plugin logs in its own logrus format (`time="…" level=… msg=…`), honouring its own `log_level`, `log_dest` and `log_file` under `options`, not the broker's logging settings.

### Behaviour clients see

- **go-auth never abstains.** Its answer is final, so `password_file` and `acl_file` on the same listener never decide anything.
- **Anonymous clients are refused.** A CONNECT without a username or without a password is refused even if the listener allows anonymous access. The plugin's C shim rejects it before any back-end is asked, and prints `error: received null username or password for unpwd check` on standard output.
- **ACL checks use the real client id and username**, including the recheck of a retained message's publisher when `check_retain_source` is enabled.
- **`files` rules:** deny rules win over grants, and `readwrite` also grants SUBSCRIBE, `#` included. Without an ACL file, `files` grants everything only when it is the only configured back-end.
- **SIGHUP replaces the whole file snapshot** for the `files` back-end and JWT files mode. Deleted users and rules disappear after a successful read. If a read fails partway through or the loader rejects the files, the previous snapshot stays in force. Reloading does not invalidate verdicts before their cache deadlines.

### Caches

- Unless the plugin option `cache` is set to `"true"`, every check asks the back-ends.
- With the memory cache, authentication results stay in the plugin on each node. ACL verdicts go into the broker's verdict cache for `acl_cache_seconds` ± `acl_jitter_seconds`, shared by all nodes of a cluster. `cache_refresh` does not extend those ACL entries. A negative `auth_cache_seconds` or `acl_cache_seconds` prevents storing new verdicts of that kind.
- With the plugin option `cache_type` set to `"redis"`, both caches stay in the plugin and use go-auth's keys, refresh and `cache_reset` (which flushes the configured database). A zero Redis lifetime uses 60 seconds. A negative lifetime prevents new writes but does not skip lookups of existing keys. If Redis is unavailable at startup, the broker checks the back-ends without caching until Redis answers a lookup. The keys contain the username, password, topic and client id in recoverable form, as in go-auth. Protect the cache database accordingly.

### Differences from the Go plugin

- The plugin option `mysql_allow_native_passwords` set to `"false"` is not enforced: the MySQL driver can't refuse the `mysql_native_password` method. A configuration that go-auth refuses at startup for this reason loads; configurations that work under go-auth behave the same.
- The Redis back-end and cache accept the cluster metadata of Redis 7 and later. go-auth's pinned Redis client retries forever on it.
- LDAP rejects passwords that are not UTF-8.
- When `prefixes` maps two back-ends to the same prefix, the first configured mapping wins. In go-auth the result depends on Go's map order.
- Some Argon2id parameter sizes that Go accepts are rejected, and oversized work parameters are bounded.
- HTTP and remote JWT back-ends don't use proxy environment variables. A nonpositive `http_timeout` or `jwt_http_timeout` uses 60 seconds. Idle pooled connections expire after 90 seconds.
- A Redis command follows one cluster redirection. When a cluster connection fails, the client refreshes the topology and retries if it finds a different owner for that slot.
- Error messages in the log come from different drivers.

## In a cluster

- Give every node the same plugin declarations and options. For [`mqext_kms.so`](kms-signed-connect.md), use the same pinned public keys and ACL policy on all nodes. For compatibility plugins, let every node reach the back-ends. Add, remove or reconfigure a plugin only with the whole cluster stopped: every node applies replicated ACL checks through its own copy of the plugin, and a node configured differently would decide differently. The node serving a client authenticates it.
- For plugins that answer ACL checks, one node obtains the verdict and commits it through the shared journal so each node applies the same decision at the same point. A delivery or will that is waiting for a verdict is replicated state. If the node asking the back-end fails, the coordinator asks again.
- Deliveries and wills waiting for an ACL check count toward the [global queue limits](../operate/configuration.md#limits-and-delivery). If a new one would exceed either limit, the broker drops it. A will releases its slot when the check finishes or the will expires.
- A reusable verdict (auth-plug `acl_cacheseconds` above 0, go-auth's memory cache) is shared by all nodes until it expires. The plugins cache per process, so a cluster asks the back-end less often than separate brokers would. Authentication caches stay per node.
