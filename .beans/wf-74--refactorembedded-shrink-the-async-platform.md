---
# wf-74
title: 'refactor(embedded): shrink the async platform footprint on a constrained board'
status: todo
type: task
priority: low
tags:
    - effort::M
    - type::refactor
    - agent::firmware
    - area::embedded
created_at: 2026-09-28T04:44:59Z
updated_at: 2026-12-28T03:35:56Z
parent: wf-75
---

> Imported from GitLab wf-72, opened 2026-09-13.

`embassy_executor` is attributed 12.1 KiB of flash in the
`bins/wayfinder-wl55jc` relay image, and 22.7 KiB once the management port is
linked. That reading is misleading in a way worth recording before anyone
tries to "optimise embassy", which is not the opportunity here.

## What the number actually is

`cargo bloat` attributes `TaskStorage::<F>::poll` to `embassy_executor`, but
`F` is **our** coroutine — rustc inlines an async fn's body into its own poll
when the `#[task]` lives in the binary. So these entries are our async code,
not the executor's:

| symbol | flash |
|---|---|
| `TaskStorage<wayfinder_wl55jc::____embassy_main_task…>::poll` | 9.9 KiB |
| `TaskStorage<wayfinder_wl55jc::radio::__radio_task…>::poll` | 6.8 KiB |
| `TaskStorage<wayfinder_wl55jc::mgmt::__mgmt_task…>::poll` | 5.5 KiB |

(the third only exists with the management port linked.)

The executor's own machinery is the small remainder.

## Why this is the same mechanism as a known stack problem

The identical inlining decision is what makes `just stack-budget-wl55jc` need
`--task-poll-pct 30` instead of the default 8%: `main`'s poll frame is
6,820 bytes of *permanently reserved stack* on a 30,784-byte region. On the
nRF boards the equivalent frame is 892-956 bytes, because
`wayfinder_nrf::node::run` is a `#[task]` in a **library** crate — rustc then
emits the body as a separate `___run_task_inner_function0` and the poll is a
trampoline.

So one change plausibly improves both flash and stack: **move this board's
task bodies into a library crate.** Attempted already and it does *not* work
within the binary — putting the mesh loop in its own `#[task]` in
`main.rs` made the frame worse (9,860 bytes, plus a second task pool), because
the outlining is a crate-boundary effect. It needs a real board-support crate,
the shape `libs/wayfinder-nrf` has.

## What to investigate

- **Extract a board-support crate** and measure the effect on both the poll
  frames (flash) and the reserved stack. Design 25 §4.3 argues this should
  wait for a second STM32WL board so the seam is not guessed at; that
  argument is about API design, and the size data may outweigh it.
- **Whether the `--task-poll-pct 30` override can then go away**, which is
  the real prize: it is currently the one relaxed static gate in the repo,
  and `scripts/stack-budget.py` is explicit that a per-board percentage
  should be a reasoned exception rather than a habit.
- **Audit `embassy-executor` features.** This board enables
  `platform-cortex-m` + `executor-thread` only; the nRF boards also enable
  `log`. Confirm nothing pulls in formatting or tracing that a board does
  not use.
- **`lora_phy` at 7.0 KiB** is in the same platform bucket and is probably
  irreducible, but worth confirming nothing is enabled that a mesh PHY does
  not need (its `lorawan-radio` feature is already off).

## Not in scope

Changing the async model, replacing embassy, or making the driver
non-async. The shared planning logic in `wayfinder-driver-core` is
deliberately synchronous already; this is about where the async *shells* are
compiled, not about removing them.

Part of the "fit a full node on a 256 KB / 64 KB part" effort.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-13.

Part of wf-75 — the measured budget and the two routes to closing the 28.8 KiB flash gap live there.

### crew-benj2468 — 2026-12-08

🤖 **firmware-engineer**: re-measured on `main` (`ec0a034`), `bins/wayfinder-wl55jc`, `--release`. Nothing was changed.

The issue's main prize has already been won. #174 is what won it, not a board-support crate:

| | issue (Sept) | now |
|---|---|---|
| `main` task poll, stack frame | 6,820 B | **1,236 B** |
| largest task poll, stack frame | 6,820 B | 1,236 B (`just stack-budget-wl55jc`: OK at 12%, budget 4,333 B) |
| `main` task poll, flash | 9.9 KiB | 4.2 KiB (`0x10c4`) |
| `radio_task` poll, flash | 6.8 KiB | 4.7 KiB (`0x12dc`) |
| deepest chain under a poll | – | 15,452 B, 43% of the 36,112 B region |

Image: flash 216,440 B (`.vector_table` 312 + `.text` 156,420 + `.rodata` 55,784 + `.data` 3,924). Statics 29,416 B (`.data` + `.bss` 25,492).

What is left of wf-74:
- **The gate override.** The WL55 is now at `--task-poll-pct 12`, down from 30. The 8% default would give 2,888 B, and the 1,236 B poll fits under that. Dropping the override is a `justfile` and CI edit, so it is Ben's to make. I have not run the gate at 8% in CI form, only read the numbers.
- **Flash.** The two polls together are about 9 KiB. That is our async code, inlined. As design 28 §5.3 argues for `run_once_with_mgmt`, moving it into a library crate would move the code, not remove it. I don't expect a board-support crate to win back any measurable flash, and I'm not proposing one for size alone.

My recommendation is to close wf-74 as done by #174, or narrow it to the gate-override line above. The flash gap in wf-75 is decided by design 28 §9, which is still Proposed.

---

_Migrated from GitHub issue #74 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Re-measured at HEAD (footprint-engineer, 2026-12-19)

Measured at `f4080668`, `bins/wayfinder-wl55jc`, `--release` (`opt-level = "z"`, fat LTO, profile `wl55jc`). Two toolchains, because they differ here (wf-pbkg): CI's 1.96.1 through `just stack-budget-wl55jc`, and the devShell's nightly 1.99.0 (2026-08-13) through `cargo build --release`. Flash is `.vector_table + .text + .rodata + .data` and statics `.data + .bss`, from `readelf -SW`; per crate is `cargo bloat --release --crates`; per symbol `nm -S --size-sort -C`. Flash figures include the checkout's path in panic locations (wf-v848), so compare them only with a build from the same path.

| | Sept | 2026-12-08 | now |
|---|---|---|---|
| `embassy_executor` (`cargo bloat --crates`, relay) | 12.1 KiB | | **9.3 KiB** |
| `main` task poll, flash | 9.9 KiB | 4,292 B | 4,292 B (`0x10c4`) |
| `radio_task` poll, flash | 6.8 KiB | 4,828 B | 4,828 B (`0x12dc`) |
| largest task-poll stack frame | 6,820 B | 1,236 B | 1,252 B on CI 1.96.1, 1,236 B nightly |
| task-poll budget at `--task-poll-pct 12` | | 4,333 B | 4,261 B (region 35,512 B on CI) |

The firmware-engineer's 2026-12-08 reading still holds to the byte on nightly. At the gate's default 8% the CI budget would be 2,840 B, so the 1,252 B poll fits with room; dropping the `--task-poll-pct 12` override remains the only item left here, and it is a `justfile` and CI edit (Ben's). `lora_phy` is 7.0 KiB, unchanged.
