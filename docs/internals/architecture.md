# Architecture

Brokers handle MQTT connections locally and agree on state through transactions on one shared database.

```text
clients ── L4 address (owned by the network) ──┬── node A ─┐
                                               ├── node B ─┼── SQL database: MQTT rows, journal, leases
                                               └── node C ─┘
each node:
  mqx-server   JSON broker config, listeners: TCP / TLS / WebSocket (mqx-ws), PROXY protocol (mqx-proxy)
    └ mqx-broker   sessions, QoS flows, retained, will, keepalive
        ├ mqx-auth    password_file / acl_file decisions; third-party plugin contract
        ├ mqx-extauth mosquitto-auth-plug and mosquitto-go-auth ports, back-end clients (wired in by mqx-server)
        ├ mqx-codec   MQTT 3.1 / 3.1.1 / 5 wire format
        ├ mqx-topic   validation, matching, subscription index
        └ runtime/database    ordered writes, replay and leases
```

## Ownership

| Crate | Responsibility |
| --- | --- |
| `mqx-topic` | Topic validation and matching identical to Mosquitto; the subscription index used for routing |
| `mqx-codec` | Encode/decode MQTT 3.1 / 3.1.1 packets (and MQTT 5 in `v5`); Mosquitto's per-protocol wire validation; no I/O |
| `mqx-auth` | Load `password_file` / `acl_file`; answer allow / deny / ignore exactly as Mosquitto's built-in plugins |
| `mqx-extauth` | Rust ports of third-party auth plugins behind the `mqx-auth` plugin contract, with their back-end clients (HTTP, SQL, LDAP, Redis, memcached, MongoDB, gRPC). The only crate that performs back-end I/O for authorization |
| `mqx-proxy` | Read PROXY protocol v1/v2 headers and their TLS TLVs as Mosquitto's `enable_proxy_protocol` does; no I/O in the parser |
| `mqx-ws` | Upgrade HTTP to WebSocket with Mosquitto's built-in handshake rules; expose the MQTT byte stream as `AsyncRead`/`AsyncWrite` |
| `mqx-broker` | Protocol engine, session lifecycle, delivery, shared database and standalone storage |
| `mqx-server` | The `mqextended` binary: [JSON broker configuration](../operate/configuration.md), listeners, TLS, signals, wiring of the crates above |
| `mqx-difftest` | Test-only: runs one scenario against Mosquitto and `mqextended` and compares client transcripts |

Lower crates never depend on higher ones. `mqx-codec`, `mqx-topic`, `mqx-auth` and the `mqx-proxy` parser stay sans-IO so their parity tests run without sockets.

## Request flows

- **CONNECT:** authenticate locally, then commit the client ID claim. The previous connection can no longer act for the new session epoch.
- **PUBLISH:** order the command in the shared journal. Every broker applies the same change. Only the broker with the current session sends a message to that client's socket.
- **Node loss:** the database clock determines lease expiry. A live broker records the loss, which releases ownership and triggers the appropriate wills. Other brokers do not wait for a majority.
- **Restart:** load MQTT sessions, subscriptions and messages, then replay newer journal entries. See [data model](data-model.md) for what is saved.
