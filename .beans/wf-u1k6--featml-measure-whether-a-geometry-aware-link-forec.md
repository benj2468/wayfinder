---
# wf-u1k6
title: 'feat(ml): measure whether a geometry-aware link forecast changes next-hop choice and delivery'
status: completed
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-20T16:22:32Z
updated_at: 2026-12-20T21:24:57Z
---

🤖 **ml-engineer**: follow-up to wf-w4ct (ml/README.md, 'With the neighbour's position'). On MOBILE fields, the neighbour's relative position and velocity at GNSS precision cut the 5 s link-forecast error by 25% (48% on moving links) and the 15 s error by 20%; history alone gave 2-4%. Lower forecast error is not delivery: a closer forecast can still pick the same next hop. Before any design doc for a position TVLV, measure it in the sim alone: rank each node's candidate next hops by a path metric built from the geometry forecaster (quality + loss_ahead_db) against the router's own choice and the oracle next hop (wayfinder_ml.oracle), on the same held-out MOBILE seeds, and report how often the choice differs and the delivery that would follow. If the forecast rarely changes the choice, a position TVLV is not worth its bytes. Part of wf-9.

## Summary of Changes

`wayfinder_ml.hop_choice` and `hop_choice_baseline` rank each node's candidate next hops by the router, by a perfect reading of the present, and by each link forecaster, and score each pick by its ETX regret a horizon ahead (ml/README.md, "Does the forecast change the next hop?"). On MOBILE fields, a perfect present lands within 0.005–0.015 ETX of the best pick 5 s ahead, while the router's pick costs 0.42–0.49 more. Geometry changes 9–15% of picks without a consistent gain, so a position TVLV is not worth its bytes for foresight in next-hop choice. `hop_choice.bypasses` shows where the router loses: 93–99% of its misses are a relay picked over a direct neighbour that is cheaper, because a hop costs 10/255 under the `min` clamp and link quality is a signal-strength score. Filed as wf-13uq for the routing-engineer.
