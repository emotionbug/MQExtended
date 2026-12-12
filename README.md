# MQExtended

MQExtended is an MQTT broker that takes the place of Mosquitto. Run several of them together and the service keeps going when one stops.

[한국어](README.ko.md)

## Why use it

- **Your clients stay as they are.** MQExtended behaves like Mosquitto 2.1.4, so devices and apps connect without any change. The few [differences](docs/reference/mosquitto-compatibility.md) are written down.
- **Your Mosquitto files still work.** It reads your password file, ACL file, dynamic-security file and `mosquitto.db`. Only the broker settings move from `mosquitto.conf` to a [JSON file](docs/operate/configuration.md).
- **One broker can fail.** Put three brokers behind one address. A client can connect to any of them. When one stops, sessions, subscriptions, retained messages and queued messages are still there. See [Cluster](docs/operate/cluster.md).
- **The usual broker features.** MQTT 3.1, 3.1.1 and 5 over TCP, TLS, WebSocket and Unix sockets, bridges, persistence, `$SYS` topics, and the [auth plugins](docs/security/auth-plugins.md) many Mosquitto sites use.
- **Made to run in production.** Prometheus metrics, health checks, [upgrades](docs/operate/upgrades.md) one broker at a time, and a Helm chart for Kubernetes.
- **AWS options, off by default.** Log in with a [token signed by an AWS KMS key](docs/security/kms-signed-connect.md), or serve part of the [AWS IoT API](docs/aws-iot/README.md) to AWS IoT SDKs and devices.

## Try it

You need Rust, a C compiler, `make`, `pkg-config` and the OpenSSL 3 headers. On Debian or Ubuntu, install `build-essential`, `pkg-config` and `libssl-dev`.

```sh
cargo build --release -p mqx-server
cat > mqx.json <<'EOF'
{
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true}
  ]
}
EOF
target/release/mqextended -c mqx.json
```

In another terminal, subscribe and publish with the Mosquitto clients:

```sh
mosquitto_sub -t hello &
mosquitto_pub -t hello -m world
```

This configuration accepts connections from your own machine only and asks for no password. Do not use it for a real service.

## Next steps

| I want to | Read |
| --- | --- |
| Install it on a server | [Install on Linux](docs/install/linux.md) |
| Run a cluster on Kubernetes | [Install on Kubernetes](docs/install/kubernetes.md) |
| Run several brokers against one PostgreSQL database | [Shared database](docs/operate/cluster.md#shared-postgresql-database) |
| Replace a running Mosquitto | [Migrating from Mosquitto](docs/install/migrate-from-mosquitto.md) |
| Look up a setting | [Broker configuration](docs/operate/configuration.md) |
| Move to a new version | [Upgrades](docs/operate/upgrades.md) |
| Check performance before going live | [Performance](docs/operate/performance.md) |
| See everything | [Documentation](docs/README.md) |

## Development

```sh
cargo test --workspace
```

Tests that compare MQExtended with a real Mosquitto need extra setup and are skipped by default. See [Testing](docs/contributing/testing.md#differential-tests).

## License

Original MQExtended code is [MIT licensed](LICENSE). You can use it in commercial products without publishing your changes. When redistributing it, keep the license and [third-party notices](THIRD-PARTY-NOTICES) with your copy.
