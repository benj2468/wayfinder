---
# wf-2omz
title: 'fix(driver): a send on a slow link stops every other link until it is done'
status: todo
type: bug
priority: normal
tags:
    - area::driver
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T20:08:19Z
---

Found while writing design 72. The host loop awaits each send (`dispatch` in `libs/wayfinder-driver/src/driver.rs`), so on a node with a LoRa module and a Wi-Fi link nothing is received, forwarded or answered while the module transmits. At SF7, 125 kHz that is 149 ms for an 83-byte frame and 830 ms for the largest, 512 bytes (`LoRaPhy.airtime_s`). A UDP or raw link whose socket buffer is full does the same until it drains.

Read from the code and calculated, not reproduced. Start with a failing test: two links, one whose `send` takes a second, and a frame for the other link that must not wait for it. `LinkT` takes `&mut self` for both directions, so a send that outlives one turn of the loop needs the link to own its task or its buffer.
