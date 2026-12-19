---
# wf-72
title: 'refactor(routing): shrink the routing core''s RAM and flash footprint'
status: draft
type: task
priority: normal
tags:
    - area::embedded
    - area::routing
    - effort::L
    - needs-design
    - type::refactor
created_at: 2026-09-28T04:44:49Z
updated_at: 2026-12-16T04:20:10Z
parent: wf-75
---

> Imported from GitLab wf-70, opened 2026-09-13.

The routing core is the single largest consumer of both flash and RAM on a
constrained board, and on a 64 KB / 256 KB part that is what decides whether
a full node fits at all. This is an investigation ticket: the goal is to know
*what* the size buys before deciding what to give up.

## The measurement

`bins/wayfinder-wl55jc`, relay only (no management port), at
`opt-level = "z"` with fat LTO, capacity profile `wl55jc`
(16 originators, 1 interface, `max_frame_len` 512).

**RAM — statics total 34,744 of 65,536.** One symbol is 56% of it:

| symbol | bytes |
|---|---|
| `wayfinder_wl55jc::___embassy_main::POOL` | **19,608** |
| `wayfinder_log::ring::RING` | 4,128 |
| (main-task static) | 2,048 |
| `wayfinder_alarm::global::PROCESS_BOARD` | 1,688 |
| `radio::RX_QUEUE` | 1,104 |
| `wayfinder_log::filter::FILTER` | 1,072 |
| `radio::radio_task::POOL` | 1,048 |
| `__RTT_CHANNEL_BUFFER` | 1,024 |

That 19,608-byte pool is `main`'s task future, which holds the `Driver` and
therefore the `CentralRouter` and its tables. **It is the routing core's
resident footprint**, and it is the number this ticket is really about.

**Flash — 52.4 KiB across the routing crates:**
`wayfinder_embedded_driver` 20.5 KiB, `wayfinder` 18.8, `batman` 13.1. The
largest single functions:

| function | size |
|---|---|
| `CentralRouter::handle_frame_with_metrics` | 13.8 KiB |
| `BatmanEngine::handle_rx` | 9.0 KiB |
| `wayfinder_driver_core::poll_due_all` | 5.2 KiB |
| `wayfinder_driver_core::handle_link_result` | 4.7 KiB |
| `wayfinder_embedded_driver::dispatch` | 3.8 KiB |

## What to investigate

- **Where the 19.6 KB actually goes.** Which tables dominate at this profile
  — `originators` (16), `ident_table` (16), `link_quality` (16),
  `neighbor_keys` (8), the `max_frame_len` 512 buffers? A per-field
  breakdown is the first deliverable; everything else is guesswork without
  it. Note prior art: the capacity-profile work already took
  `CentralRouter` down from ~74 KB, and `generic_const_exprs` was rejected
  then for making `where` clauses viral across crates.
- **Whether `max_frame_len: 512` can come down.** It is pinned to
  `lora_link::MAX_REASSEMBLED_LEN` by a `const` assertion because a smaller
  router buffer silently drops frames the radio accepted — principally
  authenticated OGMs at ~260 bytes. So the real question is what a full
  authenticated OGM costs and whether 512 has slack, not whether the
  assertion can be relaxed.
- **Monomorphisation cost.** Every const-generic parameter is in these
  symbols' names, so a board pays for its own instantiation. Does anything
  get instantiated more than once per image? Is `handle_frame_with_metrics`
  at 13.8 KiB a candidate for splitting the cold paths out of the hot one?
- **Whether the resident set can shrink rather than the tables.** The pool
  holds the router for the node's life because the driver owns it across
  awaits. Is any of it only needed transiently?

## Constraints this must not break

- `max_frame_len` must stay >= the link's reassembly ceiling — the assertion
  in `bins/wayfinder-wl55jc/src/main.rs` exists because the failure is
  silent and looks like healthy routing that carries nothing.
- `originators` and `ident_table` must stay powers of two.
- The profile mechanism itself (`define_profile!` / `router_for!`) is the
  agreed shape; this is about the numbers and the code size, not a new
  abstraction.

Part of the "fit a full node on a 256 KB / 64 KB part" effort; see design 25
§4.1's correction for why that is currently impossible.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-13.

Part of wf-75 — the measured budget and the two routes to closing the 28.8 KiB flash gap live there.

### crew-benj2468 — 2026-12-14

🤖 **firmware-engineer**: a measured lever for this issue, found while looking for wf-74/#75 savings in my lane. It is in `libs/wayfinder`, so it is the routing-engineer's to take or decline. I have changed nothing.

**All of the double-precision soft-float in the WL55 relay comes from one function: `RateEstimator::observe` (`libs/wayfinder/src/lib.rs:327`).** The STM32WL55's Cortex-M4 has no FPU (`thumbv7em-none-eabi`), so every `f64` operation is a `compiler_builtins` call. The other boards have a single-precision FPU only, so `f64` is soft-float on them as well.

Measured on `main` (`8154e18`), `bins/wayfinder-wl55jc`, `--release`, from `nm -S` and `objdump -d`:

| symbol | bytes |
|---|---|
| `RateEstimator::observe` (blend inlined) | 444 |
| `__adddf3` / `__muldf3` / `__divdf3` | 864 + 778 + 882 |
| `__aeabi_dcmple`, `ul2d`, `ui2d`, thunks | 120 + 112 + 64 + 52 |
| **total** | **3,316 B (≈3.2 KiB)** |

In the disassembly, `observe` is the only caller of `__aeabi_dadd`/`dmul`/`ddiv`/`dsub`/`dcmple`/`ul2d`. `ui2d` probably comes from the log formatter's `record_f64`, and that one stays.

Two costs, not one:
- **Flash:** about 3.2 KiB of the roughly 42 KiB gap design 28 measures for the management port. That is not enough to decide design 28 §9, but it is about the size of the other single items in §5.3.
- **Cycles on the packet path:** `observe` runs once per frame. Each time `now` advances it does four `f64` divides, four multiplies and several adds in software. On the relay nothing ever reads the estimate, because the board has no management port to serve `GetMetrics`.

A possible shape, for routing to judge: keep the EWMA in fixed point (for example bytes/sec in Q16.16 in a `u64`, with `alpha` from integer milliseconds), and convert to `f64` only in `rate()`, which only the management read path calls. The documented behaviour of `RateEstimator` stays the same. Its existing tests would pin that.

---

_Migrated from GitHub issue #72 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Re-measured at HEAD (footprint-engineer, 2026-12-19)

Measured at `f4080668`, `bins/wayfinder-wl55jc`, `--release` (`opt-level = "z"`, fat LTO, profile `wl55jc`). Two toolchains, because they differ here (wf-pbkg): CI's 1.96.1 through `just stack-budget-wl55jc`, and the devShell's nightly 1.99.0 (2026-08-13) through `cargo build --release`. Flash is `.vector_table + .text + .rodata + .data` and statics `.data + .bss`, from `readelf -SW`; per crate is `cargo bloat --release --crates`; per symbol `nm -S --size-sort -C`. Flash figures include the checkout's path in panic locations (wf-v848), so compare them only with a build from the same path.

Design 37 measured at `f3df8dc0`. Its levers, against today's image:

| | design 37 | now (nightly) |
|---|---|---|
| image flash | 229,616 | 214,376 |
| `Driver::run_once` | 22,356 | 22,304 |
| `CentralRouter::handle_batman_frame` | 14,008 | 13,944 |
| `BatmanEngine::handle_rx` | 10,024 | 10,344 |

- **§5.1 (no whole-struct `Debug` in a per-frame `trace!`): landed** (#203). The three `trace!(?ogm …)`-style sites are gone from `libs/batman/src`.
- **§5.2 (one cold `trace_drop` per module): not done**, and not re-measured; it waits on design 37 §8.1, which is Ben's (wf-208).
- **§6 (a static ceiling on an image that cannot change its filter): still holds, and is still the largest lever on this board.** Rebuilt with `features = ["release_max_level_<lvl>"]` added to the board's `tracing` line (scratch, reverted; the board already names `tracing`, so `Cargo.lock` is unchanged), same scratch target dir and `RUSTFLAGS` as the baseline:

| build | `.text` | `.rodata` | flash | Δ flash | statics | Δ statics | deepest chain |
|---|---|---|---|---|---|---|---|
| today | 154,004 | 56,124 | 214,376 | | 29,452 | | 15,452 (43%) |
| `release_max_level_debug` | 133,736 | 20,824 | 156,744 | **−57,632** (−26.9%) | 27,388 | −2,064 | 15,444 (40%) |
| `release_max_level_info` | 131,784 | 16,560 | 150,300 | **−64,076** (−29.9%) | 27,160 | −2,292 | 15,436 (40%) |

Design 37 had −60,920 and −67,252 from a larger image; §5.1 (measured there at −3,180 B, all of it logging) accounts for most of the difference. The relay still has no runtime filter control (no management port, nothing in `bins/wayfinder-wl55jc/src` touches the filter, release `DEFAULT_LEVEL` is `Info`), so §8.2 option A still loses nothing it can emit. The stack does not move (the deepest chain runs through `verify_signature`).

RAM levers (§5.4) were not re-measured: RAM is still not this board's constraint (30,024 B statics on CI, 53% deepest chain).
