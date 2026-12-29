---
# wf-ogmf
title: 'fix(driver): a linux node sends no advert over ble'
status: completed
type: bug
priority: high
tags:
    - area::driver
created_at: 2026-12-27T17:00:00Z
updated_at: 2026-12-27T17:00:00Z
---

Since #584 a `wayfinder-tap` with a BLE link sends none of its own adverts there, so no node on the other side has a route to it. It logs "link frames are too small for this node's OGMs" once at startup.

**Cause.** `poll_due_ogms` skips a link whose frames are smaller than `ogm_floor()`, the bare advert with a multicast record. The floor counted every group the capacity profile has room for: 64 for `host`, so 406 B, and BLE leaves 256 B. Boards and tests use profiles of 16 groups or fewer, which fit.

Found while writing tests for wf-xw0d.

## Summary of Changes

`ogm_floor()` counts the groups joined now. A Linux node is silent over BLE only once it is in 40 groups or more, and warns again when its groups change.

`a_host_sized_router_is_heard_on_ble` (`libs/wayfinder-driver-core/src/lib.rs`) failed before.
