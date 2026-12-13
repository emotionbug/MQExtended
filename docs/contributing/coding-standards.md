# Coding standards

Use these rules when changing the broker. See the [workspace map](../internals/architecture.md#where-to-look-in-the-workspace) for ownership and [testing](testing.md) for checks.

## Crates

- One public API per crate, re-exported from `lib.rs`. No pass-through modules.
- `mqx-topic`, `mqx-codec` and `mqx-auth` are sans-IO: no sockets, no async runtime, no global state. Loading a file from a path is the only I/O allowed, and every loader has a pure `parse` beside it.
- `unsafe` is forbidden workspace-wide. The one exception is in `mqx-server`'s listener, which registers its accept sockets with the Tokio reactor; Tokio has no safe way to wait for accept readiness.

## Parity code

- A port of Mosquitto behaviour carries a comment naming the Mosquitto file and function. That comment is the review checklist: the reader compares the two side by side.
- Keep the structure of the C code when porting non-trivial routines (same branch order, same early returns) so the comparison stays line-by-line. Rewrite for idiom only where behaviour is obviously identical.
- Compare with Mosquitto 2.1.4 itself, including quirks. Use reference test cases, tool output or a [differential test](testing.md#differential-tests). Document deliberate differences and their client-visible effects in [Mosquitto compatibility](../reference/mosquitto-compatibility.md#deliberate-deviations).

## State versions

- Keep [SQL migrations](../reference/database.md) separate from the [broker state version](../operate/upgrades.md#state-versions). Reject incompatible versions without discarding data.
- Before the first release, keep both versions at 1. Edit `001_initial.sql` for PostgreSQL, MySQL/MariaDB and Oracle together. Keep automatic setup, `--print-schema` and DBA installation in sync. Test recovery of data written by the same build and retain the Mosquitto import path.
- After release, leave published SQL files unchanged. Register new numbered migrations in order in `Engine::schema_migrations`. If the persisted format or interpretation of a committed command changes, bump `mqx_broker::STATE_VERSION`, support the preceding release's state and preserve the old behaviour while its version is active. Test upgrades from that release.

## Errors

- One `thiserror` enum per crate boundary. Variants carry what the caller needs to choose a reaction (a CONNACK code, a disconnect, a log line with the file line number).
- Validate at the boundary (wire, config file), trust types inside. A decoded packet is valid by construction.
- No catch-all `Other(String)` variants.

## Comments and noise

- Comments explain why. Delete any comment whose removal loses nothing.
- No commented-out code, no `TODO` stubs, no decorative dividers.
- Never print secrets: password hashes and passwords stay out of `Debug` output and logs.
