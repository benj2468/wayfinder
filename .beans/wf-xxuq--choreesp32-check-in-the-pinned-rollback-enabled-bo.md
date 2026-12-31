---
# wf-xxuq
title: 'chore(esp32): check in the pinned rollback-enabled bootloader (design 31 §9 option a)'
status: todo
type: task
priority: normal
tags:
    - agent::firmware
created_at: 2026-12-16T04:59:18Z
updated_at: 2026-12-31T13:53:58Z
---

Design 31 §9 option A, which Ben picked on 2026-12-12. The ESP32's update path (fwslot.rs) stages, arms and confirms through otadata, but the bootloader espflash bundles is built without CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE, so an image that never confirms is booted again on every reset instead of reverted.

Build the bootloader once with espflash's own recipe (cargo build-bootloaders in an espflash checkout; ESP-IDF at a named commit, the ESP32 fragment plus CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y). Commit the .bin beside bins/wayfinder-esp32/partitions.csv with a note giving the IDF commit, the fragment and the SHA-256. Pass --bootloader in .cargo/config.toml's runner.

Needs an ESP-IDF install, which the agents' box has no room for, so it is Ben's to build. HIL proof is design 31 §9's: an image that never confirms, reset twice, must come back on the old slot with otadata Aborted and firmware status reporting the revert; the stock bootloader must boot the bad image both times.
