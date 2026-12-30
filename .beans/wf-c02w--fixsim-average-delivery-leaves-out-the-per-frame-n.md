---
# wf-c02w
title: 'fix(sim): average_delivery leaves out the per-frame noise the medium loses frames to'
status: completed
type: bug
priority: low
tags:
    - area::sim
    - area::ml
created_at: 2026-12-28T15:33:58Z
updated_at: 2026-12-29T21:24:56Z
---

🤖 **ml-engineer**: found while tracing wf-w0xy.

`Simulation.average_delivery` (`sim/src/wayfinder_sim/scenario.py`) says it is the share of frames a link delivers in the long run, "per-frame noise averaged away". `FreeSpacePathLoss.average_delivery` returns the delivery at the mean signal instead, and calls the noise measurement error. It is not: `evaluate` draws the noise and decides each frame's delivery with it. On a good link the noise can only take delivery down, so the figure is too high.

How much, on `draw_field` seeds 0-99 with the default ranges, against the noise averaged over:

- links above 0.5: 0.013 too high on average, 0.040 at the 90th percentile, 0.109 at worst. On the reroute sweep's sharper waterfall it is worse.
- the `ml` labels, which price links with it (`generate.channel_graph`): the best next hop changes on 333 of 24,362 pairs (1.4%). Taking the noiseless one gives up 1.0 points of delivery on those pairs on average.

So no `ml` conclusion should turn on it, but the labels and every absolute delivery read from it are off. `delivery_rank_shadow.py` prices routes with it too. Its `in_use` reads 1 to 2 points above what was delivered, which this may explain (not checked).

`FieldDraw.delivery_at` is noiseless too, and says so. Three `ml` scripts read a link's delivery from it: `hop_choice_baseline.py`, `link_trend_baseline.py` and `insider_locate.py`. Check each when this is fixed; none was re-run for this bean.

To do: average over the noise in `FreeSpacePathLoss.average_delivery` (and through `Faded`, `TerrainMasked` and `EarthOccluded`), as `frame_delivery` in `sim/scenarios/reroute_sweep.py` does, then delete that copy. Labels change, so it needs a schema version bump and the README tables measured again. Take it with the next change that regenerates the data.

## Summary of Changes

🤖 **ml-engineer**:

- `FreeSpacePathLoss`, `AcousticChannel` and `Faded` average over the per-frame noise in `average_delivery` (`channel.average_over_noise`). `TerrainMasked` and `EarthOccluded` pass through to them. `Simulation.average_delivery`, and so `generate.channel_graph` (`ml/src/wayfinder_ml/generate.py`), reads it.
- `FieldDraw.delivery_at` stays noiseless, since the drawn fields and the sweeps' flow picks are defined on it. `FieldDraw.average_delivery` is the new one with the noise. `reroute_sweep.py` uses it in place of its own copy, which is deleted.
- Schema version 7. The `ml/README.md` tables computed from the labels are measured again. Labelled both ways on the same runs, 1.0% of labels change and no difference between two policies moves by more than 0.6 points.
- The `in_use` question is answered: without the noise it reads 0.3 to 1.7 points above what was delivered, with it -0.2 to +0.5 (`delivery_rank_shadow.py`, one draw).
- The three scripts that read `FieldDraw.delivery_at`: `insider_locate.py` drew report losses from it, so too many reports arrived. It now uses the noise, and its `reports` rows are measured again. `hop_choice_baseline.py` and `link_trend_baseline.py` keep the order of their policies with the noise counted. Their tables are out of date for another reason, something that merged since and was not traced, which is wf-lob3.
- The attacked-field table moved far more than the label did. That is #563, not the noise and not the sim's drawn OGM schedule (`ml/README.md`, "What moved this table").
- Not re-run: `insider_locate --fading`, and the two live-mesh sections, whose code is on other branches.
