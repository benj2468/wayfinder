---
# wf-qcga
title: 'feat(esp32s3): firmware for the esp32-s3, and xtensa images in the hil archive'
status: completed
type: feature
priority: normal
tags:
    - area::embedded
    - effort::M
created_at: 2026-12-16T05:33:34Z
updated_at: 2026-12-16T05:33:34Z
---

Firmware for the ESP32-S3 on the HIL rig. The board was added on the assumption that it would build on upstream rustup. It does not: the S3 is Xtensa LX7, and stock nightly (rustc 1.99 / LLVM 23) lists `xtensa-esp32s3-none-elf` but knows no `esp32s3` CPU and fails inside `compiler_builtins` (`Cannot select … TargetConstantPool … float`). So it builds on the same Espressif fork the ESP32 uses. The RISC-V C3 is the upstream part (wf-dq4i).

## Summary of Changes

- **`libs/wayfinder-esp`** (new): the ESP32 board's chip-agnostic modules, moved out so both boards share them. These are the durable identity, the `MeshLink` enum, `EspClock`, `halt`, and the management serve loop, now generic over any `embedded-io-async` stream. There is one feature per chip (`esp32`, `esp32s3`, `esp32c3`), forwarded only to the Espressif crates. It is a member of the S3's workspace so `just clippy-esp32s3` lints it.
- **`bins/wayfinder-esp32`**: rewired onto the shared crate with no behaviour change. Its release stack figures are identical (poll 896 bytes, deepest chain 36,384 bytes = 34%).
- **`bins/wayfinder-esp32s3`** (new): serves the management API over the on-die USB-Serial-JTAG (one cable for flash, JTAG and management). `esp-println` is pinned to `uart`. It uses the ESP32's capacity profile and partition table. The release image is 471,008 bytes. The stack is 246,656 bytes; the poll frame is 864 bytes and the deepest chain is 15%.
- **`nix/esp-toolchain`** (new): Espressif's rustc fork and `xtensa-esp-elf` GCC as autoPatchelf'd derivations pinned by hash, for aarch64- and x86_64-linux. The std library's `Cargo.lock` is checked in, so `-Zbuild-std` vendors without import-from-derivation, and the derivation fails if that copy drifts from `rust-src`.
- **`nix/firmware.nix`**: builds `firmware-esp32` and `firmware-esp32s3`, each with its `partitions.csv`, and adds both to `firmware-hil`, so the HIL archive carries them. Both are exposed as flake packages on Linux.
- **`scripts/stack-budget.py`**: `--chip esp32s3`, with the S3's DRAM range and that part's own binutils.
- justfile `*-esp32s3` recipes; `esp_targets` now includes `esp32s3`.
