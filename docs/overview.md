# Overview

MQExtended is an MQTT broker for people who run Mosquitto and want it to survive the loss of a server, without touching their clients.

## Who it is for

You have devices or services that connect to Mosquitto. You cannot change them: their protocol version, keepalive, reconnect behaviour and topics are fixed, or nobody knows what they are. Your network already spreads one public address over several machines. You want every machine to accept any client, and the service to keep working when one machine dies.

## What you get

- **The same behaviour as Mosquitto.** MQExtended follows what Mosquitto 2.1.4 does on the wire and when it checks passwords and permissions, so clients need no update. [Mosquitto compatibility](reference/mosquitto-compatibility.md) lists what is covered and the few deliberate differences.
- **A move without client changes.** Rewrite the broker settings as [JSON](operate/configuration.md) and start `mqextended` where you started `mosquitto`. Your password, ACL and dynamic-security files work as they are, and MQExtended imports `mosquitto.db`. See [Migrating from Mosquitto](install/migrate-from-mosquitto.md).
- **A cluster where every broker serves clients.** Any client can connect to any broker. Messages reach subscribers on every broker. A client that reconnects to another broker gets its session back. Losing one broker of three loses no session, subscription, retained message or queued message.
- **Limits that keep it running.** Mosquitto's defaults let sessions, queues and logs grow until someone cleans up. MQExtended sets limits by default: unused sessions expire, offline queues have a cap, damaged data is set aside, and a broker protects its own disk and rotates its log file. A client notices only after a long absence or a large backlog. [Defaults](reference/mosquitto-compatibility.md#defaults) lists the settings you can change.
- **AWS IoT interfaces if you want them.** Separate TLS endpoints can accept AWS SDK requests and AWS IoT devices. They are off by default, and ordinary MQTT listeners do not get AWS IoT permissions. See [AWS IoT compatibility](aws-iot/README.md).

## What it does not do

- It does not ask clients to change so that clustering is easier: no redirects, no features that need MQTT 5, no forced reconnect settings.
- It does not balance load. The network in front of the cluster decides which broker a connection reaches.
- It does not load Mosquitto C plugins. A [fixed set of plugins](reference/mosquitto-compatibility.md#plugins) is built in.

## How it works

Every broker in a cluster keeps a full copy of the shared data: sessions, subscriptions, retained messages and queued messages. A change is written to a shared log and takes effect once most of the brokers have it. The brokers that remain after a failure therefore hold everything that was confirmed. [Architecture](internals/architecture.md) and [Data model](internals/data-model.md) explain this in detail.
