---
# wf-c02w
title: 'fix(sim): average_delivery leaves out the per-frame noise the medium loses frames to'
status: todo
type: bug
priority: low
tags:
    - area::sim
    - area::ml
created_at: 2026-12-28T15:33:58Z
updated_at: 2026-12-28T15:33:58Z
---

🤖 **ml-engineer**: found while tracing wf-w0xy.

`Simulation.average_delivery` (`sim/src/wayfinder_sim/scenario.py`) says it is the share of frames a link delivers in the long run, "per-frame noise averaged away". `FreeSpacePathLoss.average_delivery` returns the delivery at the mean signal instead, and calls the noise measurement error. It is not: `evaluate` draws the noise and decides each frame's delivery with it. On a good link the noise can only take delivery down, so the figure is too high.

How much, on `draw_field` seeds 0-99 with the default ranges, against the noise averaged over:

- links above 0.5: 0.013 too high on average, 0.040 at the 90th percentile, 0.109 at worst. On the reroute sweep's sharper waterfall it is worse.
- the `ml` labels, which price links with it (`generate.channel_graph`): the best next hop changes on 333 of 24,362 pairs (1.4%). Taking the noiseless one gives up 1.0 points of delivery on those pairs on average.

So no `ml` conclusion should turn on it, but the labels and every absolute delivery read from it are off. `delivery_rank_shadow.py` prices routes with it too. Its `in_use` reads 1 to 2 points above what was delivered, which this may explain (not checked).

`FieldDraw.delivery_at` is noiseless too, and says so. Three `ml` scripts read a link's delivery from it: `hop_choice_baseline.py`, `link_trend_baseline.py` and `insider_locate.py`. Check each when this is fixed; none was re-run for this bean.

To do: average over the noise in `FreeSpacePathLoss.average_delivery` (and through `Faded`, `TerrainMasked` and `EarthOccluded`), as `frame_delivery` in `sim/scenarios/reroute_sweep.py` does, then delete that copy. Labels change, so it needs a schema version bump and the README tables measured again. Take it with the next change that regenerates the data.
