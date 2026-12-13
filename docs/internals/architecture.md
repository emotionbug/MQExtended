# Broker architecture

Each MQExtended process owns its client sockets. In database mode, all brokers apply the same ordered changes to their own in-memory MQTT state. In standalone mode, one process applies the changes locally. See [deployment options](../overview.md) for the operational trade-offs.

## Request flows

1. **Accept a connection.** The server accepts TCP or Unix sockets. Depending on the listener it decodes a trusted proxy header, negotiates TLS or upgrades HTTP to WebSocket. The MQTT codec then sees a byte stream.
2. **CONNECT.** The receiving broker checks the listener's authentication policy and claims the client ID. A new claim invalidates the previous connection's session generation, including on another broker.
3. **PUBLISH.** The broker checks permissions. In database mode it commits the change and establishes the order of concurrent writes. Every broker applies that order, but only the broker serving a recipient writes to its socket. Protocol acknowledgements do not wait for the background MQTT table update.
4. **Disconnect or node loss.** A normal disconnect updates the session. If a broker disappears, the database lease expires and a surviving broker records the loss. Session expiry and will rules then apply. Clients must reconnect themselves.

For the journal, table updates and restart sequence, see [how MQTT state is stored](data-model.md). For authentication callbacks and queued deliveries, see [external plugins in a cluster](../security/auth-plugins.md#in-a-cluster).

## Where to look in the workspace

| Code | Responsibility |
| --- | --- |
| [mqx-server](../../crates/mqx-server/src/) | `mqextended` CLI, JSON, process lifecycle, listeners, TLS, HTTP, plugin setup, local files and outbound AWS integrations |
| [mqx-proxy](../../crates/mqx-proxy/) and [mqx-ws](../../crates/mqx-ws/) | PROXY protocol v1/v2 and MQTT over WebSocket |
| [mqx-codec](../../crates/mqx-codec/) and [mqx-topic](../../crates/mqx-topic/) | MQTT 3.1, 3.1.1 and 5 packets, topic validation, matching and the subscription index |
| [mqx-auth](../../crates/mqx-auth/) and [mqx-extauth](../../crates/mqx-extauth/) | File and Dynamic Security policies, plugin contract and optional external backends |
| [mqx-broker](../../crates/mqx-broker/src/) | MQTT sessions, subscriptions, QoS, wills, routing, limits and state changes |
| [Database runtime](../../crates/mqx-broker/src/runtime/database.rs) and [drivers](../../crates/mqx-broker/src/runtime/database/) | Schema checks, database authentication, leases, ordered journal, recovery and MQTT rows |
| [mqx-atrest](../../crates/mqx-atrest/) | Encryption of standalone storage |
| [mqx-bridge](../../crates/mqx-bridge/) | Outgoing broker connections and topic forwarding |
| [mqx-iot](../../crates/mqx-iot/) | Optional AWS IoT request handling, authorization and state |
| [mqx-difftest](../../crates/mqx-difftest/) and [mqx-bench](../../crates/mqx-bench/) | [Mosquitto comparisons](../contributing/testing.md#differential-tests) and [load generation](../operate/performance.md) |

The transport and backend code handles network I/O. Packet validation and topic matching can be tested without sockets. Every broker must apply the same change to the same data. [On-demand reads](data-model.md#recovery) use MQTT rows protected by the broker's recorded position, not a new decision from an external service.
