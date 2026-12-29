---
# wf-lpct
title: 'feat(mgmt): report the routing loops a node meets'
status: todo
type: feature
priority: low
tags:
    - area::mgmt
created_at: 2026-12-27T18:00:00Z
updated_at: 2026-12-27T18:00:00Z
---

`BatmanEngine::loops_met` counts the relayed packets that came back to this node (design 62 §3.3), but nothing outside the engine reads it. A count that grows says that nodes around this one disagree about a route.

Put it on the management API beside the other routing counts, as a rate if the reader needs one. The `add-metric` skill has the steps.
