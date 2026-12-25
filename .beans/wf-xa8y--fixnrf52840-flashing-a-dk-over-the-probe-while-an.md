---
# wf-xa8y
title: 'fix(nrf52840): flashing a dk over the probe while an update is unconfirmed boots the old image'
status: completed
type: bug
priority: normal
tags:
    - area::embedded
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-25T21:32:00Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced.** No failing test: it needs a DK holding an unconfirmed update.

**Where.** `justfile:616` (`flash-nrf52840`) and `flash_all` in `libs/wayfinder-hil/src/board.rs`.

Neither erases the bootloader state page at `0x6000`. If it says "swapped, not confirmed", embassy-boot reverts on the next reset and puts the old image back over the one just flashed.

`flash_all`'s doc comment describes this and says "Today nothing sets it". `BootHandshake::arm` in `libs/wayfinder-nrf/src/fwslot.rs` now does.

**Smallest fix.** Erase that page in both places before the reset, and correct the comment. The ESP32 runner's `--erase-parts otadata` is the same thing.

Related: wf-309.

## Summary of Changes

Both ways of flashing a DK now blank the bootloader's state page first: `justfile:619` (`flash-nrf52840-app`, which `flash-nrf52840` also runs) and `Board::flash_all` at `libs/wayfinder-hil/src/board.rs:216`. They write the same small HEX file. The probe erases the whole page to write it, and a blank page means "boot what is there". A test holds the file's address to the DK's `memory.x`.

A bare `cargo run --release` in `bins/wayfinder-nrf52840` still does not blank it. Needs a run on a DK before it is merged; the pull request has the steps.
