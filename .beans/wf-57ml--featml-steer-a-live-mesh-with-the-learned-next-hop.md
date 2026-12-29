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

- Measured with code that stays on the branch `agent/ml/steering-experiment`, not on `main`: it needs a router hook that no node uses.
- Result, on the selection set (seeds 1000–1039, 40 fields of each kind, on which every variant was compared): the model delivers the same as today's router, except on fields with lasting fades (+1.6 points). Design 41's rule, given each link's true delivery, gains 1.5 to 5.1 points, nearly all there is to gain by re-ranking. A small model that learns each link's delivery from what a node hears gains 0.7 to 4.8 there, and 1.3 to 4.9 on seeds 2000–2039, which no choice was made on, on the router after #500. Every table is in `ml/README.md` on that branch.
- Next step in design 59 and wf-lk59.
