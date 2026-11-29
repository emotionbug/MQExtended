# MQExtended documentation

Use this index to evaluate MQExtended, deploy and operate it, or contribute to its development.

[한국어](ko/README.md)

## Start here

- [Overview](overview.md) — What MQExtended is, who it's for, non-goals and milestone direction.

## Install

- [Install on Linux](install/linux.md) — Build and check a Linux release bundle, then install a standalone systemd service.
- [Install on Kubernetes](install/kubernetes.md) — Choose a topology, install with Helm on EKS and restart or roll out broker Pods.
- [Migrate from Mosquitto](install/migrate-from-mosquitto.md) — Check configuration and version differences, learn client behaviour from broker logs, carry over state and cut over.

## Operate

- [Broker configuration](operate/configuration.md) — JSON settings and examples.
- [Run a cluster](operate/cluster.md) — Configure the `cluster` object, set up the network, bootstrap nodes, change membership and understand what clients see on node failure.
- [Upgrades](operate/upgrades.md) — State versions, standalone upgrade and rollback, and rolling cluster upgrades.
- [Backup and restore](operate/backup-and-restore.md) — Take a cold backup and verify the restored cluster before routing client traffic.
- [Storage encryption](operate/storage-encryption.md) — Configure broker storage encryption with customer-managed AWS KMS keys.
- [Monitoring](operate/monitoring.md) — `$SYS` topics, the Mosquitto HTTP API, the cluster status endpoint and Prometheus metrics.
- [Performance](operate/performance.md) — Run `mqx-bench`, choose workloads and qualify a deployment.

## Security

- [Authentication plugins](security/auth-plugins.md) — Enable the built-in mosquitto-auth-plug and mosquitto-go-auth ports; check combinations, client-visible differences, caching and cluster behaviour.
- [Dynamic security](security/dynamic-security.md) — Enable the built-in plugin, handle first start and check cluster replication and differences from Mosquitto.
- [KMS-signed CONNECT](security/kms-signed-connect.md) — Authenticate AWS workloads with KMS-signed MQTT CONNECT tokens.

## AWS IoT compatibility

- [AWS IoT documentation](aws-iot/README.md) — A map of the 16 pages for setting up and using the AWS IoT-compatible interfaces.

## Reference

- [Mosquitto compatibility](reference/mosquitto-compatibility.md) — The parity contract: reference version, rule catalogue and deliberate deviations.
- [Glossary](reference/glossary.md) — Terms used in the documentation.

## Internals

- [Architecture](internals/architecture.md) — Crate layering, request flows, cluster design and why Raft came first.
- [Data model](internals/data-model.md) — State tiers, replicated commands and on-disk layout.

## Contributing

- [Development](contributing/development.md) — Toolchain, the Mosquitto 2.1.4 reference build and commands.
- [Testing](contributing/testing.md) — Test layers, parity tables and differential tests against real Mosquitto.
- [Coding standards](contributing/coding-standards.md) — Rust conventions, parity comments, errors and module shape.
