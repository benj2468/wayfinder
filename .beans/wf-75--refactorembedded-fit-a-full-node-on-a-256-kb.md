---
# wf-75
title: 'refactor(embedded): fit a full node on a 256 KB flash / 64 KB RAM part'
status: draft
type: epic
priority: normal
tags:
    - area::embedded
    - area::routing
    - effort::L
    - needs-design
    - type::refactor
created_at: 2026-09-28T04:45:03Z
updated_at: 2026-12-16T04:20:10Z
---

> Imported from GitLab wf-73, opened 2026-09-13.

Umbrella for the size work wf-71-wf-74. **The goal: a node with a management
API on a part with 256 KB of flash and 64 KB of RAM.** Today it does not
fit, by a measured 28.1 KiB of flash.

Every board in this repo until now had room to spare. The nRF52840 has
1 MB / 256 KB — 4x both — so nothing forced the question. The
NUCLEO-WL55JC (`bins/wayfinder-wl55jc`) is the first part where the stack
itself is the constraint, and it is already the largest variant of its
family with no external flash on the board.

## The budget, measured

`bins/wayfinder-wl55jc` at `opt-level = "z"` + fat LTO, capacity profile
`wl55jc`:

| | flash of 262,144 | statics of 65,536 |
|---|---|---|
| **relay only** (no management port) | 215,412 — **46,732 spare** | 34,744 → 30,792 stack region |
| **with management port** | 290,916 — **over by 28,772** | 46,952 → 18,584 stack |
| cost of the port | +75,480 | +12,208 |

The relay fits and passes `just stack-budget-wl55jc`. The management port is
built and measured on branch `bjc/wl55jc-mgmt-port`, committed as `wip`
precisely because it does not link against the real `memory.x`.

**Design 25 §4.1 originally concluded flash was not a constraint. That was
wrong and is corrected in the doc:** the figures came from an F411 image that
calls `run()`, not `run_with_mgmt`, so LTO had stripped the entire protobuf
dispatch. The budget described a smaller program than the one it was
reasoning about.

## Where it goes

Flash, relay image:

| | KiB | |
|---|---|---|
| Rust `core` (fmt etc.) | 37.1 | ~13 of it dead weight — **wf-71** |
| mesh routing (`wayfinder`, `batman`, drivers) | 52.4 | **wf-72** |
| crypto (curve25519, sha2, blake2, auth) | 33.6 | **wf-73** |
| platform (embassy, `lora-phy`, RTT) | 23.0 | **wf-74** |
| logging + alarms | 5.6 | |
| **the board's own code** | **0.9** | |

RAM: one symbol is 56% of all statics — `___embassy_main::POOL` at 19,608
bytes, which is the `Driver` and the `CentralRouter` it owns. That is **wf-72**.

The board's own code being 908 bytes is the point: there is no application
layer to trim. The mesh stack *is* the application, and it has filled the
part.

## Two routes to closing the 28.8 KiB, and they are not exclusive

1. **Make the product smaller** — wf-71 (~13 KiB, known cause and fix, the
   only certain win), then wf-72/#71/#72. wf-71 alone leaves ~16 KiB
   outstanding, so it is necessary and not sufficient.
2. **Make a constrained board answer fewer request kinds.** The +75 KB is
   the protobuf dispatch: `handle_router` 13.3 KiB, `wayfinder_protos`
   22.6 KiB, `prost` 11.9 KiB. Cutting the surface collides with
   `rpc_table!`'s declare-once contract, where a kind absent from the table
   does not compile — deliberately, so a request cannot be silently
   unanswerable. Changing that is a change to a shipped crate's central
   invariant and **needs its own design doc**; it is not filed yet.

Route 2 is the larger lever and the worse precedent. Route 1 is bounded and
benefits every board. Worth deciding which before anyone starts.

## Why it matters

Without a management port this board cannot be reached by
`libs/wayfinder-hil`, cannot be enrolled, cannot renew a certificate
(design 24), and has **no observability at all once SWD is unavailable** —
which is its current state on the bench. It is a LoRa relay that works and
cannot be administered.

## Not yet measured

The durable store (design 22's flash A/B store plus identity persistence),
which this board also needs to be a real mesh member. Given how tight the
budget is, its cost should be measured before it is promised.

---

_Migrated from GitHub issue [#75](https://github.com/benj2468/wayfinder/issues/75), opened by benj2468._
