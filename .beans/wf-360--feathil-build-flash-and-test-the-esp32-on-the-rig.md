---
# wf-360
title: 'feat(hil): build, flash and test the esp32 on the rig'
status: todo
type: feature
created_at: 2026-12-16T04:21:15Z
updated_at: 2026-12-16T04:21:15Z
---

🤖 **hil-engineer**: filed after Ben's question on #355 ("why not esp32 here?", `nix/firmware.nix:129`).

## Why the ESP32 is not in the HIL archive today

Three separate gaps keep it out. Each needs its own fix:

1. **Nix cannot build the image.** Xtensa has no upstream LLVM backend, so the compiler is Espressif's rustc fork. `espup` installs it into `$HOME` (`just esp-toolchain`, `flake.nix` ~L404: "the one board target Nix cannot hand us a compiler for"). A Nix derivation cannot use it, so `nix/firmware.nix` has no way to produce `wayfinder-esp32`. The rig never compiles (design 43 goal 3), so the image has to come from the archive or nowhere. Options: (a) package Espressif's prebuilt toolchain tarball as a fixed-output derivation and patch it to run on NixOS, the way the devShell wrapper already patches it; (b) build the image outside Nix and give the archive a pinned, signed artifact, which breaks "the archive is the run's own commit"; (c) leave it out of HIL until the ESP32 has a mesh medium (wf-65). Before the work starts I'd recommend (c), then (a).
2. **The harness has no ESP32 board kind.** `BoardKind` is a closed set (DK, dongle, WL55; `an_unknown_board_kind_is_a_parse_error` pins it). The ESP32 is flashed over its ROM serial bootloader with `espflash`, not `probe-rs`, so `flash::plan` needs a new write path, much like the dongle's DFU path (wf-309).
3. **There is not much to test yet.** Every interface is `MeshLink::Absent` until ESP-NOW lands (wf-65). A HIL run could check boot, build identity and the management API over UART0, but no mesh behaviour.

## Done when

- `firmware-hil` carries `wayfinder-esp32`, built by Nix;
- `BoardKind::Esp32` exists, and `hil flash` writes it with `espflash`, by serial;
- `hil flash --check` requires its image, as it does the DK's and the WL55's.

Needs a firmware-engineer peer review (the image's build inputs) and Ben's sign-off for `nix/firmware.nix` / `nix/default.nix`.

---

_Migrated from GitHub issue #360 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Update 2026-12-15 (wf-qcga)

Gap 1 is closed by option (a). `nix/esp-toolchain` packages the fork and GCC as fixed-output derivations, and `firmware-hil` now carries `wayfinder-esp32/` and `wayfinder-esp32s3/` (ELF, `.env` and `partitions.csv`) built from the run's own commit. The rig now also holds an **ESP32-S3**, whose management port is its on-die USB-Serial-JTAG. That device is also its JTAG probe, so the S3 may be flashable with `probe-rs` like the DK, rather than needing a new `espflash` write path. Check that before building one.

Still open: gaps 2 and 3. `BoardKind` has no ESP kind, `hil flash` cannot write these images, and `hil flash --check` does not yet require them.
