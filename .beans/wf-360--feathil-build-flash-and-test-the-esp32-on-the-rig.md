---
# wf-360
title: 'feat(hil): build, flash and test the esp32 on the rig'
status: todo
type: feature
priority: normal
tags:
    - agent::hil
    - area::embedded
created_at: 2026-12-16T04:21:15Z
updated_at: 2026-12-16T07:33:30Z
---

🤖 **hil-engineer**: filed after Ben's question on #355 ("why not esp32 here?", `nix/firmware.nix:129`).

## Why the ESP32 is not in the HIL archive today

Three separate gaps keep it out. Each needs its own fix:

1. **Nix cannot build the image.** Xtensa has no upstream LLVM backend, so the compiler is Espressif's rustc fork. `espup` installs it into `$HOME` (`just esp-toolchain`, `flake.nix` ~L404: "the one board target Nix cannot hand us a compiler for"). A Nix derivation cannot use it, so `nix/firmware.nix` has no way to produce `wayfinder-esp32`. The rig never compiles (design 43 goal 3), so the image has to come from the archive or nowhere. Options: (a) package Espressif's prebuilt toolchain tarball as a fixed-output derivation and patch it to run on NixOS, the way the devShell wrapper already patches it; (b) build the image outside Nix and give the archive a pinned, signed artifact, which breaks "the archive is the run's own commit"; (c) leave it out of HIL until the ESP32 has a mesh medium (wf-65). Before the work starts I'd recommend (c), then (a).
2. **The harness has no ESP32 board kind.** `BoardKind` is a closed set (DK, dongle, WL55; `an_unknown_board_kind_is_a_parse_error` pins it). The ESP32 is flashed over its ROM serial bootloader with `espflash`, not `probe-rs`, so `flash::plan` needs a new write path, much like the dongle's DFU path (wf-309).
3. **There is not much to test yet.** Every interface is `MeshLink::Absent` until ESP-NOW lands (wf-65). A HIL run could check boot, build identity and the management API over UART0, but no mesh behaviour.

## Done when

The first item was finished by #367 and #380. The rest covers **every ESP board**: the C6 the rig holds now (`AC:EB:E6:0B:AA:2C`, on its native USB since 2026-12-16), the S3 when it is cabled again, and the original ESP32 once one is.

- [x] `firmware-hil` carries the ESP images, built by Nix (#367: `wayfinder-esp32/` and `wayfinder-esp32s3/`; #380: `wayfinder-esp32c6/`; each with its `partitions.csv`).
- [ ] `BoardKind::Esp32s3`, `Esp32c6` and `Esp32` exist (#373).
  - The S3 and C6 have one USB device as both probe and management port, the way the WL55 does (`a_probe_and_management_port_may_share_one_serial`).
  - The original ESP32 has no probe. Its management port is its CP2102/CH340 bridge.
- [ ] `hil discover` handles `303a:1001` (#373) **without guessing the chip**. Every Espressif USB-Serial-JTAG (S3, C3, C6, H2) has that id and the same product string, so a new device is drafted commented out, with `espflash board-info` as the way to ask the chip.
- [ ] `hil flash` writes each ESP's image without losing its `partitions.csv` and the `wayfinder` store partition, which holds its identity:
  - the S3 and C6 with `probe-rs` if that keeps them, otherwise with `espflash --partition-table`;
  - the ESP32 with `espflash` over its bridge, since it has no probe.
- [ ] `hil flash --check` requires their images, as it does the DK's and the WL55's.

## Owner

The **hil-engineer**: the remaining work is in `libs/wayfinder-hil`, and possibly `nix/machines/hil-rig`. The **firmware-engineer** reviews it, since it owns the images being flashed. Ben's sign-off for `nix/firmware.nix` and `nix/default.nix` is no longer needed, because #367 made those changes and has merged.

Two questions need the rig, which agents may not touch. Ask Ben to run them; the board-side results so far are in the updates below.

1. Does `probe-rs download` of an ESP's ELF keep the partition table and the identity partition? Compare `node-info`'s MAC and public key before and after.
2. Can `probe-rs` reset the C6 at all? `probe-rs reset --chip esp32c6` (0.32.0, without `--probe`) failed with `cannot parse integer from empty string`.

---

_Migrated from GitHub issue #360 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Update 2026-12-15 (wf-qcga)

Gap 1 is closed by option (a). `nix/esp-toolchain` packages the fork and GCC as fixed-output derivations, and `firmware-hil` now carries `wayfinder-esp32/` and `wayfinder-esp32s3/` (ELF, `.env` and `partitions.csv`) built from the run's own commit. The rig now also holds an **ESP32-S3**, whose management port is its on-die USB-Serial-JTAG. That device is also its JTAG probe, so the S3 may be flashable with `probe-rs` like the DK, rather than needing a new `espflash` write path. Check that before building one.

Still open: gaps 2 and 3. `BoardKind` has no ESP kind, `hil flash` cannot write these images, and `hil flash --check` does not yet require them.

## Update 2026-12-16: the S3 on the rig, measured

The S3 is now cabled by its **native USB port** (`303a:1001`, `/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_C4:9E:7E:12:B8:08-if00`), and `espflash` is on the rig (system-17). PR #367's Nix-built image runs there:

- `node-info` answers over that port with the commit that built it.
- The identity minted on first boot is loaded again after a power cycle and after a reset.
- The log ring holds only the three bring-up records.

What this means for the harness:

- **`probe-rs` sees the S3's built-in JTAG as a probe** (`probe-rs list`: `ESP JTAG -- 303a:1001:C4:9E:7E:12:B8:08`), and `probe-rs reset --chip esp32s3` reboots it. So the S3 can probably be a `probe-rs` kind like the DK and WL55, with the probe and management port sharing one USB serial as the WL55's do. Try `probe-rs download` of the ELF before writing an `espflash` path. One caveat: `probe-rs` writes the app without our `partitions.csv`, and the durable store's partition must survive that.
- **Do not reset it with `espflash reset`.** After one, the *first* management request fails with `frame size too big` every time (3 of 3), and later requests are fine. After a power-on or a `probe-rs reset` the first request succeeds (3 of 3). It is an `espflash` artifact, not the firmware, but its mechanism is not established. It is not a reset triggered by the next open (uptime runs on unbroken across the failing request), and it is not stale boot output in the S3's transmit path (flushing that before the first frame changed nothing). Anything that opens the port first absorbs it. After `espflash flash` it survives even a `probe-rs reset`, so it lives on the host side of the port. A harness that flashes with `espflash` should open the port once and discard what it reads before its first real request.

## Update 2026-12-16 (wf-5tp5): an ESP32-C6 on the rig

The rig now holds an **ESP32-C6 DevKitC** (rev v0.2, 8 MB flash), cabled by its native USB port: `/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_AC:EB:E6:0B:AA:2C-if00`. A CH343 UART bridge (`1a86:55d3`, serial `5C92041001`) also appeared behind a new QinHeng hub, probably the DevKitC's second USB-C port. The S3's `C4:9E:7E:12:B8:08` was **not** on the bus at the time. `firmware-hil` now carries `wayfinder-esp32c6/` too.

Two observations for the harness:
- The `espflash` first-request artifact recorded above reproduces on the C6 exactly: after `espflash flash` or `espflash reset`, the first `node-info` fails with `frame size too big`, and every later one is fine.
- **`probe-rs reset --chip esp32c6` (0.32.0) does not reset the C6.** It fails with `cannot parse integer from empty string`, though `probe-rs list` sees `ESP JTAG -- 303a:1001:AC:EB:E6:0B:AA:2C`. So the "try `probe-rs` before writing an `espflash` path" idea from the S3 update does not carry over to the C6 as-is.
