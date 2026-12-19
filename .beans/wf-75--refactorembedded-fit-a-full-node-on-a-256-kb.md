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

_Migrated from GitHub issue #75 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Re-measured at HEAD (footprint-engineer, 2026-12-19)

Measured at `f4080668`, `bins/wayfinder-wl55jc`, `--release` (`opt-level = "z"`, fat LTO, profile `wl55jc`). Two toolchains, because they differ here (wf-pbkg): CI's 1.96.1 through `just stack-budget-wl55jc`, and the devShell's nightly 1.99.0 (2026-08-13) through `cargo build --release`. Flash is `.vector_table + .text + .rodata + .data` and statics `.data + .bss`, from `readelf -SW`; per crate is `cargo bloat --release --crates`; per symbol `nm -S --size-sort -C`. Flash figures include the checkout's path in panic locations (wf-v848), so compare them only with a build from the same path.

**The relay, today:**

| | CI 1.96.1 | nightly | this bean (Sept) | design 28 §2 (#94) |
|---|---|---|---|---|
| flash, of 258,048 | **213,956** (44,092 spare) | 214,180 | 215,412 | 219,348 |
| statics, of 65,536 | 30,024 | 29,452 | 34,744 | 28,008 |
| stack region | 35,512 | 36,084 | 30,792 | |
| deepest chain under a poll | 18,932 (53%, limit 60%) | 15,452 (43%) | | |

No regression: the relay is about 5.4 KB smaller than when design 28 measured it, from #211 (rolled SHA-512), #203 (design 37 §5.1) and #354 (no soft-float). The 3,480 B gap between the two toolchains' deepest chains is wf-pbkg, not new code: the nightly chain is byte-identical to the firmware-engineer's 2026-12-08 reading on wf-74.

**The port gap, re-estimated, not re-measured.** Design 28 measured the management port at +81,792 B of flash over the relay. That branch (`measure-wl55-mgmt`) is not on `origin`, so I could not rebuild it. If the port's delta is unchanged, the port image is about 213,956 + 81,792 = **295,748 B, ~37.7 KB over** (was 42.1 KB).

**The lever that now closes it on its own is design 37 §6**, the static log ceiling, re-measured below on wf-72: `release_max_level_debug` takes 57,632 B off the relay and `release_max_level_info` 64,076 B. Even if the port's own `trace!` sites save nothing, a `debug` ceiling leaves ~20 KB of flash spare under the port (295,748 − 57,632 = 238,116). That is design 37 §8.2 option B, and it costs `SetLogLevel trace` on this board; it is Ben's decision (still unrecorded, wf-208). The §5.2 codec spike would then be a second ~20 KB rather than the only way in.

What changed for the children: wf-73's SHA-512 lever is spent and its last open question is answered (no); wf-74's poll-frame prize was won by #174. wf-72 holds the one large lever left.
