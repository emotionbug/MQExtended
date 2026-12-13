# Coding standards

Commit to a shape. Every rule below removes a form of hedging.

For testing rules, see [testing](testing.md).

## Crates

- One public API per crate, re-exported from `lib.rs`. No pass-through modules.
- `mqx-topic`, `mqx-codec` and `mqx-auth` are sans-IO: no sockets, no async runtime, no global state. Loading a file from a path is the only I/O allowed, and every loader has a pure `parse` beside it.
- `unsafe` is forbidden workspace-wide. The one exception is in `mqx-server`'s listener, which registers its accept sockets with the Tokio reactor; Tokio has no safe way to wait for accept readiness.

## Parity code

- A port of Mosquitto behaviour carries a comment naming the Mosquitto file and function. That comment is the review checklist: the reader compares the two side by side.
- Keep the structure of the C code when porting non-trivial routines (same branch order, same early returns) so the comparison stays line-by-line. Rewrite for idiom only where behaviour is obviously identical.
- Quirks stay. If a quirk is wrong for every client, it goes in [Mosquitto compatibility](../reference/mosquitto-compatibility.md#deliberate-deviations) with the reason it is invisible.

## State versions

- Use the stored [state version](../operate/upgrades.md#state-versions). A version mismatch is an explicit error, never a reason to discard data.
- After the first release, bump `mqx_broker::STATE_VERSION` when the persisted format or application of a committed command changes. Test upgrades from the preceding release.

## Errors

- One `thiserror` enum per crate boundary. Variants carry what the caller needs to choose a reaction (a CONNACK code, a disconnect, a log line with the file line number).
- Validate at the boundary (wire, config file), trust types inside. A decoded packet is valid by construction.
- No catch-all `Other(String)` variants.

## Comments and noise

- Comments explain why. Delete any comment whose removal loses nothing.
- No commented-out code, no `TODO` stubs, no decorative dividers.
- Never print secrets: password hashes and passwords stay out of `Debug` output and logs.
