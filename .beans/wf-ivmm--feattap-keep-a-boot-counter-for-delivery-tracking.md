---
# wf-ivmm
title: 'feat(tap): keep a boot counter for delivery tracking'
status: todo
type: feature
tags:
    - area::driver
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T23:30:00Z
parent: wf-7m5g
blocked_by:
    - wf-hkix
---

PR C of design 46 §9.4: the counter file over `FileStore`, bound to the node's identity and written before it is used (§3.1). Test 10. Also `AlarmKind::DeliveryEpochLost`, raised when the record is unreadable or bound to another key (§5).
