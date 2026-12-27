---
# wf-uig8
title: 'feat(driver): cap how many frames of each class wait in a link''s socket'
status: todo
type: feature
priority: normal
tags:
    - area::driver
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T20:08:19Z
parent: wf-wa92
---

Step 2 of design 72 (§3.3), needs step 1. `LinkT::queued()`, answered by the UDP and raw L2 links through `SIOCOUTQ`; the record of what each class has waiting; and the `closed` interfaces passed to `plan_dispatch`, so that a refused frame is voided and never charged to the neighbour.

Done when a NixOS or namespace test with a shaped link shows commands arriving while a bulk stream overloads it, and when TCP through a relay is within 5% of `main`.
