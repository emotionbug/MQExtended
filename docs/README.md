# MQExtended documentation

[한국어](ko/README.md)

New here? Read the [Overview](overview.md), then install on [Linux](install/linux.md) or [Kubernetes](install/kubernetes.md). If you run Mosquitto today, start with [Migrating from Mosquitto](install/migrate-from-mosquitto.md).

## Install

- [Install on Linux](install/linux.md) — one broker on one server, as a systemd service.
- [Install on Kubernetes](install/kubernetes.md) — a cluster on Amazon EKS with the Helm chart.
- [Migrating from Mosquitto](install/migrate-from-mosquitto.md) — replace a running Mosquitto and keep its data.

## Operate

- [Broker configuration](operate/configuration.md) — every setting in the JSON file.
- [Cluster](operate/cluster.md) — run several brokers together, and what happens when one fails.
- [Shared PostgreSQL database](operate/cluster.md#shared-postgresql-database) — run several brokers without Raft.
- [Upgrades](operate/upgrades.md) — move to a new version, or go back.
- [Backup and restore](operate/backup-and-restore.md) — what to copy and how to bring it back.
- [Storage encryption](operate/storage-encryption.md) — encrypt stored data with an AWS KMS key.
- [Monitoring](operate/monitoring.md) — `$SYS` topics, the HTTP API and Prometheus metrics.
- [Performance](operate/performance.md) — the load-test tool and what to check before going live.

## Security

- [Authentication plugins](security/auth-plugins.md) — check logins and permissions against a database, an HTTP service, JWT and more.
- [Dynamic security](security/dynamic-security.md) — change users and permissions while the broker runs.
- [KMS-signed CONNECT](security/kms-signed-connect.md) — log in with a token signed by an AWS KMS key.

## AWS IoT compatibility

- [AWS IoT compatibility](aws-iot/README.md) — serve part of the AWS IoT API to AWS IoT SDKs and devices. Start here for the 16 pages on this subject.

## Reference

- [Mosquitto compatibility](reference/mosquitto-compatibility.md) — what matches Mosquitto, what differs and what is not supported.
- [Glossary](reference/glossary.md) — the words these docs use.

## Internals

- [Architecture](internals/architecture.md) — how the code is organised and how a request is handled.
- [Data model](internals/data-model.md) — what is stored and what is copied between brokers.

## Contributing

- [Development](contributing/development.md) — set up the tools and the Mosquitto reference build.
- [Testing](contributing/testing.md) — how the tests compare MQExtended with Mosquitto.
- [Coding standards](contributing/coding-standards.md) — rules for the Rust code.
