# AWS IoT MQTT lifecycle events

When the AWS IoT extension is enabled on every broker replica, enrolled devices authenticated by a dedicated IoT listener emit lifecycle events. Ordinary MQTT listeners, certificate-to-username mappings, and provisioning claim sessions do not. Custom-authorizer sessions do not currently emit lifecycle events.

Subscribe with an enrolled certificate and grant it `iot:Subscribe` on the topic filter and `iot:Receive` on the event topics. `$aws/events` is reserved when the extension is enabled. Clients and REST publishers cannot forge events, and ordinary MQTT listeners cannot receive them even if a local ACL grants access to the topic. With the extension disabled, these are ordinary MQTT topics.

| MQTT topic | When the broker emits it |
| --- | --- |
| `$aws/events/presence/connected/{clientId}` | After an authorized device's successful CONNACK is written and its connection epoch is still current |
| `$aws/events/presence/disconnected/{clientId}` | An established connection ends or is fenced |
| `$aws/events/presence/connect_failed/{clientId}` | A registered, active, authenticated device fails CONNECT or Will authorization; rejected TLS credentials and anonymous attempts do not generate events |
| `$aws/events/subscriptions/subscribed/{clientId}` | A SUBSCRIBE installs or replaces at least one authorized filter |
| `$aws/events/subscriptions/unsubscribed/{clientId}` | An UNSUBSCRIBE removes at least one existing filter |

The payload contains the MQTT client ID, certificate ID, a session UUID, the event name and a Unix timestamp in milliseconds. Connect events include the peer IP when known. `thingName` appears only for exclusive thing associations. Subscription events list the affected filters, not denied requests or filters that were not removed. Clients whose IDs contain `+` or `#` do not emit lifecycle events.

Connect and disconnect share the same connection version and session UUID. A reconnect gets a new UUID and a greater version, including across Raft recovery or a saved standalone restart. Versions may skip values; they do not use AWS's inactivity reset. If the broker could not establish a disconnect cause, it omits `disconnectReason` and `clientInitiatedDisconnect` rather than guessing. A transport lost without an explicit MQTT DISCONNECT may not distinguish an orderly WebSocket close from a dropped connection.

Events are non-retained QoS 1 publications. Design consumers for duplicate or delayed delivery. Use a local topic rule that matches the event topic to send an event to an explicitly configured destination. Event rules are evaluated once, with no recursive republish. If rule work exceeds the broker's bounds, the original lifecycle transition and MQTT event delivery remain independent. Events above the 128 KiB payload limit are dropped rather than sent with incomplete data.
