---
# wf-lizb
title: 'feat(mgmt): show drops by traffic class, and set a link''s lowest class at runtime'
status: todo
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-27T20:08:19Z
updated_at: 2027-01-02T08:32:22Z
parent: wf-wa92
---

Step 3 of design 72 (§3.6), needs step 1. The `add-metric` steps for the drop count of each class on each interface; how each link's caps count (`socket`, `rate`, `none`) and the most frames that waited in the last 10 s, so that caps which do nothing can be seen; and `tx_priority_min` in `LinkFeatures` beside the other gates (proto, CLI, dashboards).



Its `tx_priority_min` item is specified by design 81 §3.1 to §3.4 (`docs/design/81-read-and-set-a-links-lowest-class.md`): the wire enum, the value in force and whether the operator set it, the read-back against an older node, and read-only on the dashboards. Tagged for the routing-engineer by that doc's decision 3 (design 72 is theirs); the simulator half is `wf-uazf`.
