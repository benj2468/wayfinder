---
# wf-f69h
title: 'refactor(wayfinder-log): render 128-bit log fields in hex to save 2.4 kb of flash on the stm32f411 (and likely the other bare-metal boards)'
status: completed
type: task
priority: low
tags:
    - type::footprint
    - area::embedded
created_at: 2026-12-17T03:47:50Z
updated_at: 2026-12-22T01:50:00Z
---

**What:** `<wayfinder_log::fmt::Wide128 as Debug>::fmt` is **2,448 bytes of `.text`** in the STM32F411 image on CI's 1.96.1 and 2,528 bytes on nightly 1.99.0 (`docs/footprint/stm32f411.md` as of 4b2c8794, since deleted; also 2,448 on the WL55 relay on CI 1.96.1, `docs/footprint/ledger.md` on PR #377's branch, closed unmerged) at a4de2b99, `--release`. It is linked only because `FieldVisitor` is held as `dyn Visit`, so `record_u128`/`record_i128` sit in the vtable. **No `tracing` callsite in either board's image logs a 128-bit field**: the only `u128`/`i128` in the routing core, drivers and board crates are `Duration::as_millis()` clamps and the Trickle scaling multiply, none of them a log field. So the 2.5 KB renders nothing today. It is also bigger than what it replaced: wf-71 measured `<u128>::_fmt_inner` at 1.7 KiB, and `Wide128` (the base-10^19 split, two 128-bit divisions by a constant, inlined at `opt-level = "z"`) came out larger.

**Measured how:** at a4de2b99, in a checkout whose absolute path is 38 characters:

```bash
T=$PWD/target/fp-fresh
(cd bins/wayfinder-stm32f411 && CARGO_TARGET_DIR=$T cargo build --release --locked)
nm -S --size-sort -C $T/thumbv7em-none-eabihf/release/wayfinder-stm32f411 | grep Wide128
```

**The lever:** render the value in hex from its two `u64` halves instead of decimal: `write!(f, "{hi:#x}{lo:016x}")` when the high half is non-zero, else `write!(f, "{lo:#x}")`, sign first. I made exactly that change in a scratch tree (not committed), rebuilt the F411 on nightly and measured: `Wide128::fmt` drops to 120 bytes, `<u64 as LowerHex>::fmt` (92 bytes) comes in, and **flash falls by 2,424 bytes** (`.text` 130,060 → 127,640, `.rodata` −4). `.data` does not move; statics and stack were not re-measured, and a formatter reached only through a vtable has no reason to move them. The same change should save about 2.4 KB on the WL55 and both nRF boards, which link the same visitor; that is an estimate from the WL55's 2,448-byte symbol, not measured. A `<u128>` placeholder, as `Fixed3` does for an out-of-range `f64`, would save about 100 bytes more.

**The trade-off:** a 128-bit field would log in hex (`0x…`) on bare metal and in decimal on a host, so the same field reads differently in a board's `GetLogs` and in a host node's log. Nothing logs one today, so nothing changes in any log that exists. The placeholder variant loses the value outright; hex keeps it, which is why hex is the suggestion. The `wayfinder-log` unit tests that assert the decimal rendering (`fmt.rs`, the `Wide128` cases) would be rewritten. On the WL55 the 2.4 KB matters: design 28 counts its flash in single kilobytes.

**Suggested owner:** firmware-engineer (the boards are the only consumer of `bare.rs`), with Ben's sign-off since `wayfinder-log` is his crate.

## Summary of Changes

`Wide128` renders in hex from its two `u64` halves, sign first. The tests that pinned decimal now pin hex.
