---
# wf-61
title: 'node-info: report the git revision the running build was compiled from'
status: completed
type: task
created_at: 2026-09-28T04:44:01Z
updated_at: 2026-09-28T04:44:09Z
---

> Imported from GitLab wf-59, opened 2026-09-10, closed 2026-09-12.

## Problem

There is no way to ask a running node **which build it is running**. Diagnosing a
live mesh today means inferring the firmware version from side channels — the
mtime of `bins/wayfinder-nrf52840-dongle/target/.../*.hex`, a shell history
entry, or asking the operator "when did you last flash it?".

This came up while investigating an `unauthenticated_traffic` alarm between the
compose node and a USB-attached nRF52840 dongle. A live-mesh auth question
usually turns on whether *both* ends carry a given fix — here, the rebooted-peer
replay-counter re-anchor (`70d5f8e`, 2026-09-06). Answering "does the board have
that commit?" required guessing from a build artifact's timestamp and then
asking the operator to confirm. That is not a diagnosis, and on a board that was
flashed weeks ago by someone else it is not even a guess.

The gap is worst exactly where it matters most: a bare-metal board has no
filesystem to inspect, no package manager, and possibly no probe attached — the
management API is the *only* thing that can answer, and it currently cannot.

## Proposal

Build the git revision into the binary at compile time and surface it in
`GetNodeInfo`.

- **Capture** the short hash + a dirty-tree marker in a build script, into a
  `const` (`env!`), so it costs nothing at runtime and is available to `no_std`
  targets. Include a fallback for builds from an archive/CI with no git dir.
- **Carry** it as a new field on the `GetNodeInfo` response in
  `libs/wayfinder-protos` (with the `//` comment `buf lint` requires).
- **Surface** it through `RouterAdapter` and then in `wayfinderctl node-info`,
  the TUI, and the web dashboard — the same path `add-metric` walks.

Applies to **host and embedded alike**: a `wayfinder-tap` container built from
`:nightly` has exactly the same "which build is this?" problem, and the compose
node in this investigation was equally opaque.

## Notes / open questions

- A dirty marker matters more than the hash for local bring-up — most bench
  flashes are from a modified tree.
- Worth considering alongside a build timestamp, though the hash is the part
  that identifies *what code*.
- Size on a board is a couple of dozen bytes of `.rodata`; the dongle is the
  tightest target (`bins/wayfinder-nrf52840-dongle`), so check it against the
  flash budget there rather than on the DK.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-11.

I think instead, we want to think of a solution that is more production grade. I want something that will work for dirty, non-diry, and TAGGED commits. If the commit is tagged, then we want to ensure we use the tag, not the commit!

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Done in `85dd963` (design 23, MR merged as `209dcda`).

- `libs/wayfinder-version` bakes the identity into `.rodata` via `build.rs`, with the resolution rules in a pure `resolve` module so they are unit-testable (a `build.rs` is not) — tag → `v0.4.0`, tag+N → `v0.4.0-12-g35dcaee`, no tag → bare hash, `-dirty` on a modified tree, `unknown` with no git dir.
- Carried as `BuildInfo build_info = 7` on `GetNodeInfoResponse` (`wayfinder.proto:1557-1605`), with `version`/`commit`/`dirty` split so a consumer can display or look up, plus a `SOURCE` enum recording where the identity came from.
- Surfaced in all three clients: `wayfinderctl` (`bins/wayfinder-ctl/tests/query.rs:414`), the TUI (`bins/wayfinder-tui/src/ui.rs:426`), and the web overview (`bins/wayfinder-web/src/components/overview.rs:127`). `None` is rendered as such rather than faked, for a node too old to answer.
- The board case the issue was actually about is covered on hardware: `libs/wayfinder-hil/tests/smoke.rs:61` `every_board_runs_the_build_in_this_tree` — which also turns "did you flash this?" into an assertion instead of a question.

---

_Migrated from GitHub issue [#61](https://github.com/benj2468/wayfinder/issues/61), opened by benj2468._
