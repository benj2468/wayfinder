---
# wf-106
title: 'test(nrf): confirm or capture the hardfault on management attach with a hil run'
status: todo
type: bug
priority: normal
tags:
    - 'area::embedded'
    - 'effort::S'
created_at: 2026-10-18T23:21:58Z
updated_at: 2026-12-10T00:02:32Z
---

## Problem

An nRF52840 board was seen to HardFault (not panic) when a management client attached over USB. Stack overflow was ruled out by measurement (~40 KB used of 145 KB). The root cause was never recorded, and no commit claims a fix.

## What has changed since

- `24bb7226` (2026-09-08) removed the SoftDevice. That takes out the leading suspects: the `blue` crate's `unsafe impl Send` on `SdHandle`, and SoftDevice syscall context.
- The board now writes a fault record (`libs/wayfinder-nrf/src/fault.rs`) and reports it, CFSR included, on the next boot.
- A HIL reproduction exists: `repeated_management_attach_does_not_fault_the_board` in `libs/wayfinder-hil/tests/resilience.rs`, `#[ignore]`d without hardware.

## To do

Run `just hil` with a DK (or dongle) as the `alpha` board.

- **If the test passes repeatedly:** close this, citing the run.
- **If it faults:** read the fault record before resetting, and attach the CFSR/HFSR/MMFAR/BFAR here.

## GitHub discussion

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27. This bug (P2) has been open since 2026-10-18 and no agent lane covers it. It is embedded/HIL work, and it needs an attached nRF board, which agents must not touch. It needs Ben.

### crew-benj2468 — 2026-12-10

🤖 **principal-engineer**: sweep 2026-12-09. My 2026-11-27 comment said no agent lane covers this bug. That is no longer true: #262 added the **hil-engineer**, whose lane is `libs/wayfinder-hil`, where this issue's reproduction lives (`repeated_management_attach_does_not_fault_the_board`, `tests/resilience.rs`).

So this P2 bug is the hil-engineer's to carry, ahead of its roadmap (`rules.md`, bugs before features). Its log (#261) does not mention it yet. What an agent can do without touching hardware is limited: make sure the test and the fault-record read-back are what the rack will run, and name this as a required run. The run itself, on an attached nRF52840, is still Ben's until the rack (design 43) can do it. If the board faults, the firmware fix is the firmware-engineer's.

---

_Migrated from GitHub issue [#106](https://github.com/benj2468/wayfinder/issues/106), opened by benj2468._
