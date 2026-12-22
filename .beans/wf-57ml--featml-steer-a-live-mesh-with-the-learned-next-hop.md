---
# wf-57ml
title: 'feat(ml): steer a live mesh with the learned next hop and measure delivery'
status: completed
type: feature
priority: high
tags:
    - area::ml
    - area::routing
created_at: 2026-12-22T18:40:00Z
updated_at: 2026-12-22T20:05:00Z
---

The next-hop model had only been scored offline, by how often it agrees with the oracle. Let it choose the next hops of a running simulated mesh and compare delivery with today's router.

## Summary of Changes

- `BatmanEngine::prefer_next_hop` (feature `steering`, only `wayfinder-py` enables it), exposed as `PyDriver.prefer_next_hop`.
- `wayfinder_ml.steering`, `steering_baseline`, `link_delivery` and `train.links`.
- Result, 40 held-out fields of each kind: the model delivers the same as today's router, except on fields with lasting fades (+1.6 points). Design 41's rule, given each link's true delivery, gains 1.5 to 5.1 points, nearly all there is to gain by re-ranking. A small model that learns each link's delivery from what a node hears gains 0.7 to 4.8. Tables in `ml/README.md`, "Steering a live mesh".
- Next step in design 59 and wf-lk59.
