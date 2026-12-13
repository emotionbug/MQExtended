# MQExtended

MQExtended is an MQTT broker written in Rust. It targets [Mosquitto 2.1.4 behaviour](docs/reference/mosquitto-compatibility.md) for MQTT 3.1, 3.1.1 and 5 clients. It reads JSON broker settings and Mosquitto password and ACL files.

[Documentation](docs/README.md) · [한국어](README.ko.md) (updated at release)

**By default, brokers share one writable SQL database.** Start with one broker. Add another behind the same address so clients can reconnect and resume a persistent session if a broker stops. Use PostgreSQL, MySQL, MariaDB or Oracle. For one process without SQL, set `standalone` to `true`.

## Try it without a database

Use a regular account. If you already have a [Linux bundle](docs/install/linux.md), use its `bin/mqextended` instead of building from source. Otherwise install [the build tools](docs/contributing/development.md#toolchain) and run from the repository root:

```sh
cargo build --locked -p mqx-server
printf '%s\n' '{"standalone":true}' > mqx.json
target/debug/mqextended --test-config -c mqx.json
target/debug/mqextended -c mqx.json
```

With no explicit listeners, this starts anonymous MQTT on loopback port 1883 and the local HTTP API on port 9883. MQTT state stays in memory.

In a second terminal, use `mosquitto-clients` and `curl`. Publish a retained message so the subscriber can start **after** the publisher:

```sh
curl -fsS http://127.0.0.1:9883/api/v1/mqx/ready
mosquitto_pub -h 127.0.0.1 -t demo/hello -q 1 -r -m world
mosquitto_sub -h 127.0.0.1 -t demo/hello -C 1 -W 5
```

Expect `ready`, then `world`. Stop the broker with Ctrl+C. The message disappears when this process exits.

## Deploy

| Task | Guide |
| --- | --- |
| Choose SQL or local storage | [Deployment options](docs/overview.md) |
| Install on a server or older Linux device | [Linux bundles and systemd](docs/install/linux.md) |
| Run on Kubernetes or EKS | [Helm installation](docs/install/kubernetes.md) |
| Connect a database, including RDS IAM | [Database setup](docs/operate/cluster.md) |
| Give a DBA the SQL files and grants | [Schema and tables](docs/reference/database.md) |
| Keep existing Mosquitto clients and data | [Migration](docs/install/migrate-from-mosquitto.md) |

For configuration, monitoring, upgrades, AWS IoT and development, see the [documentation index](docs/README.md).

## License

Original MQExtended code is [MIT licensed](LICENSE). Commercial use is allowed. Keep the license and [third-party notices](THIRD-PARTY-NOTICES) with redistributed copies.
