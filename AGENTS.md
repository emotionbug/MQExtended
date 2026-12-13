# AGENTS.md

MQExtended is a clustered MQTT broker in Rust that replaces Mosquitto without changing a single client. Existing libmosquitto clients (MQTT 3.1 / 3.1.1) see Mosquitto 2.1.4 behaviour — including `password_file` and `acl_file` semantics — while the broker runs active-active on three or more nodes behind one load-balanced address and survives the loss of a node with sessions, subscriptions, retained and queued messages intact.

MQExtended takes JSON for its broker configuration; Mosquitto's own binary still takes `mosquitto.conf`. The password and ACL files keep their Mosquitto formats.

## Repository map

- `crates/mqx-topic` — Topic name/filter validation and matching, ported from Mosquitto's `libcommon/topic_common.c`; subscription index
- `crates/mqx-codec` — Sans-IO MQTT 3.1 / 3.1.1 codec with Mosquitto's wire validation; `v5` module for MQTT 5
- `crates/mqx-auth` — `password_file` (`$6$`, `$7$`) and `acl_file` parsing and checks; the contract for third-party auth plugins (`external`)
- `crates/mqx-extauth` — Rust ports of third-party auth plugins (mosquitto-auth-plug, mosquitto-go-auth) and their back-end clients
- `crates/mqx-proxy` — Sans-IO PROXY protocol v1/v2 reader (`enable_proxy_protocol`)
- `crates/mqx-ws` — MQTT-over-WebSocket transport with Mosquitto's built-in handshake rules
- `crates/mqx-iot` — AWS IoT request routing, authorization and deterministic state applied by the broker
- `crates/mqx-broker` — Protocol engine: sessions, QoS flows, retained, will, keepalive, takeover; state through a command-based state machine
- `crates/mqx-broker/src/runtime/database` — shared SQL journal, snapshots, node leases, authentication and database drivers.
- `sql/` — Numbered migrations for PostgreSQL, MySQL/MariaDB and Oracle. Until the first release, keep schema changes in each engine's `001_initial.sql`. After release, leave published files unchanged and register new migrations in version order in `Engine::schema_migrations`.
- `crates/mqx-server` — The `mqextended` binary: JSON broker configuration, listeners, TLS, wiring
- `crates/mqx-difftest` — Differential test harness running the same scenarios against Mosquitto and `mqextended`
- `scripts/` — Generators for parity tables extracted from Mosquitto's test suite
- `docs/` — System and process knowledge, organised by reader

## Docs

`docs/` is the source of truth for system-level and process-level knowledge. **"The docs" always means this directory.** Start non-trivial work at the [documentation index](docs/README.md) and skim the relevant pages.

- `overview.md` — What MQExtended is, who it's for, non-goals and milestone direction.
- `install/` — Installing MQExtended and migrating from Mosquitto.
- `operate/` — Configuring, running, upgrading and monitoring deployments.
- `security/` — Authentication and access control for MQTT clients.
- `aws-iot/` — Setting up and using the optional AWS IoT-compatible interfaces.
- `reference/` — The Mosquitto parity contract and glossary.
- `internals/` — Crate architecture, request flows and the state model.
- `contributing/` — Development setup, testing and coding standards.

### Writing docs

- **Integrate, don't append.** Find the doc that owns the subject and rewrite the part that is now wrong.
- **Don't document logic.** Write what the code can't tell you: why it is shaped this way, the gotcha that cost an afternoon, constraints that span crates.
- **One fact, one doc.** Every other mention is a link.
- **One subject per doc.** If the subject doesn't fit in a sentence, split the doc.
- **New doc?** Put it in the directory for its readers and add a line to [the documentation index](docs/README.md), or to the [AWS IoT index](docs/aws-iot/README.md) for an AWS IoT page. Link it from the docs that should send readers there.
- **Page structure.** Use one `#` title, an opening paragraph that states the scope and audience, then `##` sections.
- **Korean translation.** `docs/ko/` and `README.ko.md` translate `docs/` and `README.md` at the same relative paths. English is the source: during development, change only the English pages and leave the Korean ones alone. When cutting a release, list the English pages changed since the previous release (`git diff --name-only <previous-release-tag> -- README.md docs ':!docs/ko'`) and bring their Korean pages up to date, adding, moving or removing pages to match.
- Code-level facts belong in comments next to the code.

### Doc voice

Plain and short. Second person. State the rule, then the reason when the reason isn't obvious. No setup-and-punchline sentences, no importance-asserting clauses, no "robust", "seamless", "simply", "just", no hedging when the answer is "do this".

## Quick start

```sh
cargo test -p <crate>                                   # tests for the crate you changed
cargo clippy -p <crate> --all-targets -- -D warnings
cargo fmt --all --check
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build cargo test -p <crate> -- --ignored   # differential tests
```

Build the Mosquitto reference first; see [docs/contributing/development.md](docs/contributing/development.md#mosquitto-reference-build).

## Critical rules

- **Mosquitto 2.1.4 behaviour is the contract, not the MQTT spec.** When they disagree, match Mosquitto and cite the source (`file.c` + function) in a comment. Read [docs/reference/mosquitto-compatibility.md](docs/reference/mosquitto-compatibility.md) before changing anything a client can observe. The [defaults](docs/reference/mosquitto-compatibility.md#defaults) document deliberate exceptions and whether an operator can override them.
- **Prove parity with Mosquitto's own artefacts.** Prefer test vectors extracted from Mosquitto's test suite, hashes from `mosquitto_passwd`, and differential runs against the real binaries over hand-written expectations.
- **Clients cannot be changed.** A fix that requires a client setting, reconnect logic or protocol version change is not a fix.
- **Upgrades run on state versions.** `mqx_broker::STATE_VERSION` identifies everything a build persists or replicates, and all brokers must support the stored database version ([upgrades](docs/operate/upgrades.md)). Until the first release the version stays 1: change a format when that is the simplest fix and add no fallback for builds that were never released. After a release, a change to a persisted or replicated format, or to how a committed command applies, needs a new state version, a reader for the previous release's version, and the old behaviour for as long as the active version is older. A build must always restore what it wrote itself, and the Mosquitto `mosquitto.db` import stays.
- **Run scoped checks.** Test the crate you changed; run the workspace suite before a milestone commit, not after every edit.
- **Commit per milestone step**, with the tests for that step passing.
