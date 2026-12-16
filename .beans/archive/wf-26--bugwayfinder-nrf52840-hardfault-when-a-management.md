---
# wf-26
title: 'bug(wayfinder-nrf52840): HardFault when a management client attaches over the USB port'
status: completed
type: bug
priority: high
tags:
    - 'area::embedded'
    - 'effort::L'
created_at: 2026-09-28T04:40:51Z
updated_at: 2026-09-28T04:40:53Z
---

> Imported from GitLab wf-24, opened 2026-08-27, closed 2026-08-31.

## Summary

The nRF52840 board intermittently dies when a management client (TUI, or a
`wayfinder-ctl` open/close) attaches over the USB CDC-ACM port. Caught once
under `probe-rs attach`: `Firmware exited unexpectedly: Exception`, PC
`0x00000a80`, immediately after `management port connected`. **Root cause still
unknown** as of 2026-08-03.

## What is established

- **It is a HardFault, not a Rust panic.** It never reaches `#[panic_handler]`,
  so none of the `PANIC_GUARD` reboot logic applied and `cortex-m-rt`'s default
  handler trapped forever — the board went dark rather than rebooting. That is
  why the crash left no trace in the log ring.
- **Stack overflow is ruled out, by measurement.** Stack painting reports a peak
  of ~40 KB against ~145 KB total (`0x20003338`–`0x200276d8`). `flip-link` moved
  the stack, it did not resize it, so the figure held before that change too.
  **Do not re-litigate this without new evidence.**
- Interrupt priorities were checked and are correct (USBD / UARTE0 / GPIOTE /
  RTC1 all at P2).

## Still open, in rough order of plausibility

1. A corrupt function pointer or return address (`UNDEFINSTR` / `INVSTATE`).
   Note `libs/blue`'s hand-written `unsafe impl Send`/`Sync` on `SdHandle` /
   `ReportQueue` — sound only while a single non-preempting executor runs.
2. An imprecise bus fault.
3. A SoftDevice syscall from a disallowed context.

## Why it has not been chased

The bug is rare, and the only instrument that observes it — an attached probe —
is itself a documented cause of faults on this board (detaching `probe-rs` from
a live SoftDevice reliably asserts). Watching for it perturbs it, so hunting a
reproduction was the wrong spend at the time.

## How to make progress now

The fault is **self-reporting**: a `.uninit` `FAULT_RECORD` survives the reset
and is re-emitted as `error!` on the next boot. So
`wayfinder-ctl --serial /dev/ttyACMX logs` recovers PC / LR / CFSR / HFSR /
MMFAR / BFAR without a probe attached.

**Read CFSR before resetting the board** — it is the field that distinguishes
the three hypotheses above, and it does not survive a power cycle.

## Related

Currently unreachable in practice, because the management API is unwired from
`bins/wayfinder-nrf52840/src/main.rs` (see the re-wiring issue). That is a
reason to fix this before re-wiring, not a reason to consider it closed.

---

_Migrated from GitHub issue [#26](https://github.com/benj2468/wayfinder/issues/26), opened by benj2468._
