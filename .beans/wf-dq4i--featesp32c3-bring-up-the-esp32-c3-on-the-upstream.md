---
# wf-dq4i
title: 'feat(esp32c3): bring up the esp32-c3 on the upstream toolchain'
status: todo
type: feature
priority: normal
tags:
    - effort::M
    - agent::firmware
created_at: 2026-12-16T05:33:23Z
updated_at: 2026-12-31T13:53:57Z
---

An ESP32-C3 board (`bins/wayfinder-esp32c3`): the first Espressif part on the **upstream** toolchain. It is RISC-V (`riscv32imc-unknown-none-elf`, a fenix target), so unlike the ESP32/S3 it needs no fork and can join `build-embedded`, `just ci` and CI's cross-compile like the Cortex-M boards.

## What is already in place

- `libs/wayfinder-esp` has an `esp32c3` chip feature. The shared identity, link, clock and serve loop have no chip `cfg`, and the C3 has the same peripherals they use (TRNG via ADC1, eFuse MAC, SPI flash, TIMG0, USB-Serial-JTAG).
- The S3 board (`bins/wayfinder-esp32s3`) is the template: management API over the on-die USB-Serial-JTAG, `esp-println` pinned to `uart`, ring-only logging, the ESP32's capacity profile and `partitions.csv`.

## The blocker: no atomic CAS on RV32IMC

The C3 has no `A` extension. `riscv32imc-unknown-none-elf` therefore has `atomic-cas: false` (it ships `+forced-atomics`, which covers load/store only), so `cfg(target_has_atomic = "ptr")` is false and **`alloc::sync::Arc` does not exist**. `tracing-core` 0.1.36 uses `Arc` and `compare_exchange` unconditionally on `no_std`, and every board links it through `wayfinder` and `wayfinder-log`. Confirmed on 2026-12-15: `cargo clippy -p wayfinder-esp --features esp32c3 --target riscv32imc-unknown-none-elf -Zbuild-std=core,alloc` fails with 9 errors, all in `tracing-core`, and none in our code.

esp-hal 1.x has no atomic-emulation trap handler. Options, roughly in order of preference:

1. **A custom target spec**: `riscv32imc-unknown-none-elf` with `atomic-cas: true` and without `+forced-atomics`, so LLVM lowers every atomic to an `__atomic_*` libcall. Provide those libcalls with a `critical_section` (sound: the C3 is single-core). rustc's own `riscv32imc-esp-espidf` target does exactly this, with ESP-IDF supplying the libcalls. Needs `-Zbuild-std`, which the ESP boards already use, and the same `vendorMultipleCargoDeps` arrangement in `nix/firmware.nix`.
2. Build for `riscv32imac` and trap-and-emulate the `A` instructions (what pre-1.0 esp-hal did). This is more moving parts, and every atomic becomes an exception.
3. Make `tracing-core` work without `Arc` upstream (for example via `portable-atomic`). This is the right long-term answer and the slowest.

## Done when

- `bins/wayfinder-esp32c3` builds and lints from the devShell's own toolchain, and runs in `build-embedded`;
- the stack gate covers it: `stack-budget.py` needs a RISC-V frame parser (`addi sp, sp, -N`) and a `CHIPS` entry, because neither the ARM nor the Xtensa parser reads it;
- `nix/firmware.nix` builds it with fenix's `rust-std` (or `rust-src` for build-std), and `firmware-hil` carries it;
- it boots on the rig's C3 and answers `GetNodeInfo` over USB-Serial-JTAG.

## Update 2026-12-16 (wf-5tp5): the C6 went first

The ESP32-C6 (`bins/wayfinder-esp32c6`) is RISC-V with the `A` extension, so it builds on the upstream path this bean describes without the atomics fix. Most of the "done when" list now exists, and a C3 can reuse it:
- `stack-budget.py` has a RISC-V parser (`arch_of` maps a chip to `"riscv"`). A C3 needs only a `CHIPS`/`ARCHES` entry.
- `nix/firmware.nix` has an `espRiscvFamily` builder, though without `build-std`, which a custom target spec (option 1 above) needs.
- `libs/wayfinder-esp` is now owned and linted by the C6's workspace.

What is left for the C3 is the blocker above plus what it implies: a board crate, and a `build-std` builder in `nix/firmware.nix` (`espRiscvFamily` has no `rust-src` or vendored `library/Cargo.lock`, unlike `xtensa`). Since `build-std` is nightly-only, the C3 would also not build on CI's stable toolchain the way the C6 does.
