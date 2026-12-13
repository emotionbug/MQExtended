# MQExtended documentation

Start with the [local MQTT example](../README.md#try-it-without-a-database) or choose a deployment below. These pages follow the current code. [한국어](ko/README.md) is updated at release.

## Install a broker

| Goal | Start here | Next |
| --- | --- | --- |
| Run one broker without SQL | [Choose storage](overview.md) | [Local persistence](operate/backup-and-restore.md#standalone-broker) |
| Run one or more Linux servers | [Linux bundle and systemd](install/linux.md) | [Connect the database](operate/cluster.md) |
| Run on Kubernetes | [Helm chart](install/kubernetes.md) | [EKS and RDS authentication](install/kubernetes.md#aws-database-login) |
| Replace Mosquitto | [Check compatibility](reference/mosquitto-compatibility.md#defaults) | [Translate the config and import data](install/migrate-from-mosquitto.md) |

## Configure the deployment

- [Broker JSON](operate/configuration.md) — listeners, TLS, client limits, logs, bridges and what you can reload.
- [Database setup](operate/cluster.md) — connection files, password or AWS login, adding brokers and handling failures.
- [SQL for DBAs](reference/database.md) — scripts for each engine, grants, schema checks and read-only queries.
- [Client access](operate/configuration.md#client-access) — password and ACL files, [Dynamic Security](security/dynamic-security.md), [external authentication plugins](security/auth-plugins.md) or [KMS-signed CONNECT](security/kms-signed-connect.md).
- [AWS IoT interfaces](aws-iot/README.md) — optional endpoints, device enrollment, policies, rules and events. You do not need them to connect to RDS.

## Run and maintain it

| Task | Guide |
| --- | --- |
| Check readiness, investigate a slow broker or collect metrics | [Monitoring](operate/monitoring.md) |
| Measure throughput, delivery latency and missed acknowledgements | [Performance testing](operate/performance.md) |
| Save or restore a deployment | [Backup and restore](operate/backup-and-restore.md) · [KMS for local files](operate/storage-encryption.md) |
| Replace or roll back a binary or image | [Upgrades](operate/upgrades.md) |

## Understand or change the broker

- [Mosquitto compatibility](reference/mosquitto-compatibility.md) and [glossary](reference/glossary.md)
- [Architecture](internals/architecture.md) and [how MQTT state reaches the database](internals/data-model.md)
- [Development setup](contributing/development.md), [testing](contributing/testing.md) and [coding standards](contributing/coding-standards.md)
