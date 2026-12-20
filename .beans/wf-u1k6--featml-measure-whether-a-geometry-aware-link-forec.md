---
# wf-u1k6
title: 'feat(ml): measure whether a geometry-aware link forecast changes next-hop choice and delivery'
status: todo
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-20T16:22:32Z
updated_at: 2026-12-20T16:22:32Z
---

🤖 **ml-engineer**: follow-up to wf-w4ct (ml/README.md, 'With the neighbour's position'). On MOBILE fields, the neighbour's relative position and velocity at GNSS precision cut the 5 s link-forecast error by 25% (48% on moving links) and the 15 s error by 20%; history alone gave 2-4%. Lower forecast error is not delivery: a closer forecast can still pick the same next hop. Before any design doc for a position TVLV, measure it in the sim alone: rank each node's candidate next hops by a path metric built from the geometry forecaster (quality + loss_ahead_db) against the router's own choice and the oracle next hop (wayfinder_ml.oracle), on the same held-out MOBILE seeds, and report how often the choice differs and the delivery that would follow. If the forecast rarely changes the choice, a position TVLV is not worth its bytes. Part of wf-9.
