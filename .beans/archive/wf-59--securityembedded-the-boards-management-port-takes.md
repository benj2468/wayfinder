---
# wf-59
title: 'security(embedded): the board''s management port takes SetAuth/SetTime with no authorization'
status: completed
type: bug
created_at: 2026-09-28T04:43:42Z
updated_at: 2026-09-28T04:43:50Z
---

> Imported from GitLab wf-57, opened 2026-09-08, closed 2026-09-12.

## What

Both nRF boards bring up a CDC-ACM management port over USB
**unconditionally** whenever USB init succeeds — no feature flag, no config
gate (`libs/wayfinder-nrf/src/node.rs:278-284`, `libs/wayfinder-nrf/src/usb_mgmt.rs`).

The embedded serve path dispatches straight to `handle_router`
(`libs/wayfinder-embedded-driver/src/lib.rs:558-575`) with **no tier check and
no `authz`**, and `Client::connect_serial` performs no handshake by design
(`libs/wayfinder-client/src/lib.rs:452-470`, contrasted there with
`connect_tls`'s RFC 7250 pinned-key handshake).

So anyone with the cable can `SetAuth` and `SetTime` against a board.

## Why this is worth revisiting now, not why it is a vulnerability

It is defensible on its own terms: physical possession of a board is already
total control of it, the port is USB rather than network, and the same
reasoning already admits the node's own seed at the self-key tier.

What changed is that it is now *reachable and useful*. Before design 20
(`!` on `bjc/embedded-wall-clock`), `SetAuth` over a board's port rejected
every certificate a real authority issues as `NotYetValid`, because an
unclocked node compared `now_unix == 0` against `not_before`. That is fixed —
which means the credential-install path over an unauthenticated port went from
inert to working.

Design 06's F7 (`docs/design/06-management-api-authentication.md:190-213`)
argued that bringing the management port up should be an explicit, auditable
act. That argument has not been revisited since the wiring returned.

## Stale documentation, which is how this went unnoticed

Two checked-in docs currently claim the port is **not** wired:

- `libs/wayfinder-server/CLAUDE.md:376-378`
- `docs/design/06-management-api-authentication.md:207-210`

Both say the nRF boards' management wiring "was removed during BLE bring-up and
has not returned". It returned (commit `d45f74b`, still present through
`24bb722`). Being corrected as part of the HIL work; noted here because the
docs are the reason nobody re-opened F7.

## Options

1. **Gate the port** behind an explicit opt-in (feature, config, or a physical
   act like a button held at boot), per design 06's F7.
2. **Authenticate it** — port the mgmt-TLS raw-public-key handshake to the
   embedded transport, so a board's port is reached the way every other node is.
3. **Accept and document it** — state the physical-possession argument in
   `libs/wayfinder-nrf/CLAUDE.md` and treat the cable as the trust boundary.

Option 3 is the status quo made honest and may well be right; the point of this
issue is that it should be *chosen* rather than inherited from a doc that says
something else.

## Relationship to the HIL work

Design 21 (`docs/design/21-hardware-in-the-loop-tests.md` §7.1) depends on this
port being reachable, and says so explicitly: the hardware rig needs no
credentials today, which is why Tier B costs nothing to stand up. That design
also states the rig must not become the reason the port stays open — its tests
are written against `wayfinder_client::Client`, so options 1 and 2 above are a
harness change and not a rewrite.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-08.

Sharpening the "stale documentation" section above, after re-reading the source on `main` post-merge (`4f52b06`).

`libs/wayfinder-server/CLAUDE.md:373-378` does not merely describe the port as unwired. It states a **requirement**, in bold, addressed to exactly the person who would wire it back up:

> What follows is a requirement on whoever wires the port up: **bring it up only when a board is configured to, never unconditionally.** Enabling it is an act that means "this node's identity and configuration are available over `/dev/ttyACM*`", and it should read that way at the call site. Nothing enables it today — the nRF boards' management wiring was removed during BLE bring-up and has not returned.

`libs/wayfinder-nrf/src/node.rs:278-284` brings it up unconditionally.

So this is not a doc that drifted behind the code. It is a recorded requirement, followed by a commit that does the thing it forbids — and the trailing "nothing enables it today" is plausibly what made the requirement read as hypothetical to whoever wired the port up next.

That does not change the options, but it does change the weight of option 3 ("accept and document it"): choosing it means consciously reversing a stated requirement, not just writing down the status quo.

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

**Resolved as option 3: accept it and say so.** The physical port is the trust boundary — anyone who can open `/dev/ttyACM*` is trusted.

Recorded in the three places that previously described an *unmet requirement*, which is what let this read as an open gap:

- `docs/design/06-management-api-authentication.md` — F7's opt-in half is explicitly **withdrawn**, with the history kept straight (F7 was twice called settled and the two settlements disagreed) and the reasoning written out.
- `libs/wayfinder-server/CLAUDE.md` — the section is now "unauthenticated, and the cable is the trust boundary" rather than "opt-in because of it", and says plainly: do not re-file this as a gap.
- `libs/wayfinder-nrf/CLAUDE.md` — a new section beside the bring-up, since that is where someone wiring a board will be looking.

Why a gate was not worth its cost, beyond the physical-possession argument the issue already made:

- **"Configured to" has no meaning on a board.** A board has no config file, so opt-in resolves to a compile-time feature baked into a shipped image — leaving the operator holding the cable as the one person who *cannot* change it. The control inverts who it is for.
- **It would remove the dongle's only observability.** No probe header, so `GetLogs` over this port is how its logs are read at all. Gating it by default takes the fallback console away exactly when it is wanted.
- **`libs/wayfinder-hil` reaches every board through it**, so a gate defaults the hardware tier off.

Two things the docs now pin down, because they are the ways this decision could be misapplied later:

1. Nothing upstream of the embedded serve path checks who is asking — `rpc.rs`'s tier model governs the TLS transport only. Do not add an embedded request assuming otherwise.
2. **A transport with no physical precondition does not inherit this answer.** Mgmt-over-BLE (parked) or a board with an IP stack re-opens F7 rather than reusing it, because there the attacker need not be in the room. That is the whole basis of this call.

---

_Migrated from GitHub issue [#59](https://github.com/benj2468/wayfinder/issues/59), opened by benj2468._
