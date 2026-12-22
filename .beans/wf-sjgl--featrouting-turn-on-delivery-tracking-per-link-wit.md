---
# wf-sjgl
title: 'feat(routing): turn on delivery tracking per link, with an alarm'
status: todo
type: feature
priority: high
tags:
    - area::routing
    - area::driver
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T20:09:26Z
parent: wf-7m5g
blocked_by:
    - wf-hkix
    - wf-okch
---

PR B of design 46 §9.4: the `track_data` bit in `LinkFeatures` (off by default), the egress pinning and `LocalSendError::TxGated`, the oversize check in `plan_dispatch`, and the two alarm kinds. Tests 2b, 2c, 7 and 8.
