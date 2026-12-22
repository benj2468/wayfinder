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

`Simulation.average_delivery` averages a link's per-frame fading, and labels are priced with it. The oracle only uses steps some router holds as a candidate path (`generate.held_graphs`). Schema version 4.

Figures in `ml/README.md` measured from `generate`'s labels at version 3 or below were labelled the old way; the README says which.
