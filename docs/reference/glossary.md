# Glossary

These terms describe [broker deployments](../overview.md), MQTT sessions and [stored state](../internals/data-model.md).

## Brokers and storage

| Term | Meaning |
| --- | --- |
| Broker or node | One running `mqextended` process. Its `node_id` identifies it in a shared database. |
| Shared database | The default mode. One or more brokers use the same writable SQL database. |
| Cluster | Brokers serving the same MQTT state through one database. Any ready broker can accept clients. |
| Standalone | A broker without SQL. MQTT state is in memory unless local persistence is enabled. |
| Lease | Time-limited ownership of a node ID. A broker must keep renewing it to serve traffic. |
| Coordinator | The active broker with the lowest node ID. It updates the MQTT tables and handles periodic work. It is not the only writer. |
| Journal | Recent committed changes, kept until both the MQTT tables and the brokers have applied them. |
| Lane | A range of journal positions used to let brokers write concurrently. |
| Applied position | How far one broker or the MQTT tables have caught up. Positions can skip numbers; they are not message counts. |
| Schema version | Which SQL migrations are installed. Separate from the [broker state version](../operate/upgrades.md#state-versions). |

## MQTT sessions

| Term | Meaning |
| --- | --- |
| Client ID | The MQTT identifier used to find or replace a session. It is not a username. |
| Persistent session | Subscriptions and delivery state that can survive disconnection. MQTT 3.x uses Clean Session off. MQTT 5 separates Clean Start from Session Expiry. |
| Transient session | A session that ends on disconnect. |
| Claim and epoch | A claim makes a connection the current owner of a client ID. Its epoch distinguishes it from older connections. |
| Takeover | A new connection claims an existing client ID and displaces the previous connection. |
| Inbox | Queued and in-flight deliveries for a session. |
| Retained message | The value stored for a topic and delivered to matching new subscriptions. It is not a session's offline queue. |

## Compatibility

A **parity rule** describes an observable behaviour of the [Mosquitto 2.1.4 reference](mosquitto-compatibility.md). A [differential test](../contributing/testing.md#differential-tests) runs a scenario against the real reference and MQExtended and compares their results.
