---
# wf-5tp5
title: 'feat(esp32c6): firmware for the esp32-c6 on the upstream toolchain'
status: completed
type: feature
priority: normal
tags:
    - area::embedded
    - effort::M
created_at: 2026-12-17T04:45:49Z
updated_at: 2026-12-17T04:45:49Z
---

An ESP32-C6 board (bins/wayfinder-esp32c6), for the C6 DevKitC added to the HIL rig on 2026-12-16.

The C6 is RISC-V **with the `A` extension** (`riscv32imac-unknown-none-elf`), so unlike the C3 (wf-dq4i) it has the atomic CAS `tracing-core` needs, and unlike the ESP32/S3 it needs no Xtensa fork. It is the S3's node on a different core: management API over the on-die USB-Serial-JTAG, ring-only logs, the same capacity profile and `partitions.csv`, and every interface `MeshLink::Absent` until ESP-NOW (wf-65).

## Summary of Changes

- `bins/wayfinder-esp32c6`: the board, built on the devShell's fenix toolchain (`riscv32imac` added to `flake.nix`). Its `Cargo.lock` is seeded from the S3's, so the boards share versions (a fresh lock had taken a newer `heapless`).
- `libs/wayfinder-esp`: an `esp32c6` chip feature. The crate's workspace moves from the S3 to the C6, so CI lints it for the first time. Under the S3 only a hand-run `just clippy-esp32s3` covered it.
- `scripts/stack-budget.py`: a RISC-V parser (`addi sp, sp, -N`, `lui`/`addi`-built constants subtracted from `sp`, calls by objdump's `<sym>` on `jalr`/`jr`/`j`) and an `esp32c6` chip entry (HP SRAM, 512 KiB at 0x40800000), with tests copied from the real listing. Deepest chain: 7% of 363,372 bytes.
- `just`/CI: `build-esp32c6`, `clippy-esp32c6`, `stack-budget-esp32c6` and `flash-esp32c6`. The C6 is in `build-embedded`, `clippy-embedded` and `stack-budget`, and in CI's `build-embedded` and `build-stack-budget`. The test image and `_ci-rust` carry the target, and the image passes the gate on CI's stable 1.96.1.
- Nix: `firmware-esp32c6` (fenix, `rust-lld`, `partitions.csv` beside the ELF), carried in `firmware-hil`.

Verified on the rig's C6 (rev v0.2, 8 MB, USB-Serial-JTAG `AC:EB:E6:0B:AA:2C`), with both the hand-built and the Nix-built image:
- `node-info` answers with the build that made the image (`source=Injected` for the Nix one).
- The identity minted on first boot is `resolved` again after a reset and after a reflash.
