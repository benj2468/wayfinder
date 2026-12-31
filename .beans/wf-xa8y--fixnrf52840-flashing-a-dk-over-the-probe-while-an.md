---
# wf-xa8y
title: 'fix(nrf52840): flashing a dk over the probe while an update is unconfirmed boots the old image'
status: todo
type: bug
priority: normal
tags:
    - agent::firmware
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-31T13:53:57Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced.** No failing test: it needs a DK holding an unconfirmed update.

**Where.** `justfile:616` (`flash-nrf52840`) and `flash_all` in `libs/wayfinder-hil/src/board.rs`.

Neither erases the bootloader state page at `0x6000`. If it says "swapped, not confirmed", embassy-boot reverts on the next reset and puts the old image back over the one just flashed.

`flash_all`'s doc comment describes this and says "Today nothing sets it". `BootHandshake::arm` in `libs/wayfinder-nrf/src/fwslot.rs` now does.

**Smallest fix.** Erase that page in both places before the reset, and correct the comment. The ESP32 runner's `--erase-parts otadata` is the same thing.

Related: wf-309.
