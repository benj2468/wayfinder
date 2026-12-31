---
# wf-mo5x
title: 'feat(fwupdate): finish design 31 §3.7''s probation on the dk and esp32 (health predicate, watchdog, reset on a probation fault)'
status: todo
type: feature
priority: normal
tags:
    - agent::firmware
created_at: 2026-12-16T04:59:18Z
updated_at: 2026-12-31T13:53:57Z
---

Both boards that take updates (libs/wayfinder-nrf/src/fwslot.rs, bins/wayfinder-esp32/src/fwslot.rs) confirm a trial image after 60 s of running and nothing else. Design 31 §3.7 steps 3-5 also ask for: the health predicate (the OGM timer fired on every interface, the durable store decoded, no fault this boot), a hardware watchdog fed from the driver loop (nRF WDT, ESP32 RTC WDT), and a fault or panic that resets rather than halts while on probation. Without them an image that hangs without resetting is never reverted. §9 leaves PROBATION_SECS and the watchdog timeout open; this item decides them.
