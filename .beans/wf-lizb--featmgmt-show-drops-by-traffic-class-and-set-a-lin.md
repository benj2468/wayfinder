---
# wf-lizb
title: 'feat(mgmt): show drops by traffic class, and set a link''s lowest class at runtime'
status: todo
type: feature
priority: normal
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-31T13:53:58Z
parent: wf-wa92
---

Step 3 of design 72 (§3.6), needs step 1. The `add-metric` steps for the drop count of each class on each interface; how each link's caps count (`socket`, `rate`, `none`) and the most frames that waited in the last 10 s, so that caps which do nothing can be seen; and `tx_priority_min` in `LinkFeatures` beside the other gates (proto, CLI, dashboards).

Its `tx_priority_min` item is built under `wf-uazf`, as design 81 §5 decision 3 recommends; the drop counts and the caps stay here.
