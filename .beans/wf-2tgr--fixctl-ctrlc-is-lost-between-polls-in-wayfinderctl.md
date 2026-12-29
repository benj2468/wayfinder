---
# wf-2tgr
title: 'fix(ctl): ctrl+c is lost between polls in wayfinderctl ping'
status: completed
type: bug
priority: normal
tags:
    - area::ui
    - effort::S
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:19:05Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `ctrl_c_between_polls_stops_the_ping` in `bins/wayfinder-ctl/tests/ping_interrupt.rs`.

**Where.** `bins/wayfinder-ctl/src/ping.rs:107`.

`ctrl_c()` is raced only against the short `ping_status` request. The loop then sleeps with nothing listening, and tokio has already replaced the default handler, so the signal is lost and the node keeps probing. When the signal does land during a request, the request is dropped half-read and `cancel_ping` reads the wrong reply.

**Smallest fix.** One pinned `ctrl_c()` made before the loop, raced against the sleep only.

## Summary of Changes

One `ctrl_c()` listener now covers the whole run. It is installed before the node is asked to probe, and raced against the sleep between polls only, so a request is never dropped half-read. The test is now `ctrl_c_stops_the_ping`, and also covers a signal that lands during a request.
