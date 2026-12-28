---
# wf-9pjm
title: 'feat(nrf52840-dongle): take signed firmware updates (design 31 §3.6)'
status: todo
type: feature
priority: normal
tags:
    - agent::firmware
    - area::embedded
    - area::firmware
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-28T03:35:56Z
---

The dongle is the last board half of design 31. The DK (#314, #323) and the ESP32 (#363) already take signed updates.

Move the dongle onto the A/B layout behind an `embassy-boot` bootloader, and answer the firmware RPCs. Design 31 §3.6 and §9 record a trap: the Open Bootloader checks its bank-0 CRC on every reset, so after the first swap it would hold the board in DFU mode. The design's answer is to package with `NO_VALIDATION`, which needs a settings-v2 Open Bootloader.

- [ ] Ben runs §7's HIL step first, with its control, on a real dongle. It decides whether `NO_VALIDATION` works there.
- [ ] The bootloader and the A/B `memory.x`, checked by `wayfinder-memory-layout`.
- [ ] The firmware RPCs on the dongle.
- [ ] Ben's HIL run before merge.

Was F.3 of the agent roadmap.
