---
# wf-1fad
title: 'fix(ml): the training labels read one frame''s fade, and name paths no router holds'
status: completed
type: bug
priority: high
tags:
    - area::ml
created_at: 2026-12-22T19:10:00Z
updated_at: 2026-12-22T19:10:00Z
---

Found by letting the labels steer a live mesh (wf-57ml): picking the slot they call best delivered *less* than today's router. Two causes, both in `generate`:

1. `channel_graph` called `Simulation.sample_channel` once per pair. That is one frame's delivery, fade included, so the cheapest path over it was the one whose links happened to be lucky at that instant.
2. The oracle used any radio link. Its best path through a neighbour is often one that neighbour's router does not hold, so the neighbour does something else with the packet, often sending it back.

## Summary of Changes

The first cause is wf-lb7e's, fixed there by `Simulation.average_delivery` (schema version 4, PR #504). This bean's fix is the second: the oracle prices a label only over steps some router holds as a candidate path (`generate.held_graphs`, called from `generate._sample`, which `sample_instant` runs), so a label never names a neighbour for a path it does not hold. Schema version 5.

The label-derived figures in `ml/README.md` are re-measured at version 5 under wf-6wqg; the README says which are still from version 3.
