---
# wf-m6tz
title: 'fix(driver): a dead or busy link silences every link configured after it'
status: completed
type: bug
priority: high
tags:
    - 'area::driver'
created_at: 2026-12-22T04:15:00Z
updated_at: 2026-12-22T04:15:00Z
---

Found by reading the host driver, then reproduced with the driver's own loop and two links.

**What happened.** `run_once` raced every link's `recv` with `select_all`, which takes the first *ready* future in list order. A link that always answers at once therefore won every time, and no link after it in the config was ever read:

- **A dead link.** While a RYLR998 module is unplugged, its link returns `Io` immediately for the whole reconnect backoff (up to 30 s, repeated until the module is back). A node with LoRa listed before Ethernet went deaf on Ethernet, and used a full core doing it. A BLE link whose Bluetooth daemon has gone does the same with `ReceiveFailed`, by reading.
- **A saturated link.** One with a frame always waiting starved the slower links behind it.

## Summary of Changes

The loop starts its poll at the link after whichever answered last, and leaves a link alone for 100 ms after `Io` or `ReceiveFailed`. A malformed frame earns no rest, since a stranger can send one.

**Not changed:** `wayfinder-embedded-driver` polls in order too (`select_array`). Its links wait on channels, so none returns an error at once, but a saturated first link could still starve a second one.
