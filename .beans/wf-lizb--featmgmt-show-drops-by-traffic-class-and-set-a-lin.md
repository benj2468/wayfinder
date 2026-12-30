---
# wf-lizb
title: 'feat(mgmt): show drops by traffic class, and set a link''s lowest class at runtime'
status: todo
type: feature
priority: normal
tags:
    - area::mgmt
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T21:00:00Z
parent: wf-wa92
---

Step 3 of design 72 (§3.6), needs step 1. The `add-metric` steps for the drop count of each class on each interface; how each link's caps count (`socket`, `rate`, `none`) and the most frames that waited in the last 10 s, so that caps which do nothing can be seen; and `tx_priority_min` in `LinkFeatures` beside the other gates (proto, CLI, dashboards).
