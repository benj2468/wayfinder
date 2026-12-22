---
# wf-lb7e
title: 'fix(ml): label faded fields from average delivery, not one channel sample'
status: completed
type: bug
priority: high
tags:
    - 'area::ml'
created_at: 2026-12-22T19:30:00Z
updated_at: 2026-12-22T20:15:00Z
---

`wayfinder_ml.generate.channel_graph` prices every edge from one `Simulation.sample_channel` call. On a field with fading (design 57, `random_field.py:build_faded_simulation`) that call returns the multipath of one instant, which is gone a fraction of a second later. The oracle then labels the next hop that happened to be in a good echo, and a model trained on it learns to guess echoes. On a field without fading the label is only off by the per-frame noise.

## What to do

- Label from what a path delivers in the long run: shadows kept, echoes averaged. `Faded.average_delivery(tx, rx)` gives it for one radio; `channel_graph` needs it through `Simulation`, for a link whose channel is wrapped in terrain or curvature too.
- Decide whether the labels of unfaded fields change with it. If they do, it is a schema version bump (see `LABEL_COST`'s doc).
- Then take the warning out of `sim/scenarios/random_field.py`'s docstrings and design 57 §3.

Until then, do not train on labels generated from a faded field. Found while building wf-fad3 (PR 485).

## Summary of Changes

`channel_graph` prices links with `Simulation.average_delivery` (wf-1fad), which now goes through `TerrainMasked` and `EarthOccluded` to the radio they wrap. Labels of unfaded fields changed too, so the schema version is 4. The warnings are gone.
