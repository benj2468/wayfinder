---
# wf-lb7e
title: 'fix(ml): label faded fields from average delivery, not one channel sample'
status: completed
type: bug
priority: high
tags:
    - area::ml
created_at: 2026-12-22T19:30:00Z
updated_at: 2026-12-22T23:43:28Z
---

`wayfinder_ml.generate.channel_graph` prices every edge from one `Simulation.sample_channel` call. On a field with fading (design 57, `random_field.py:build_faded_simulation`) that call returns the multipath of one instant, which is gone a fraction of a second later. The oracle then labels the next hop that happened to be in a good echo, and a model trained on it learns to guess echoes. On a field without fading the label is only off by the per-frame noise.

## What to do

- Label from what a path delivers in the long run: shadows kept, echoes averaged. `Faded.average_delivery(tx, rx)` gives it for one radio; `channel_graph` needs it through `Simulation`, for a link whose channel is wrapped in terrain or curvature too.
- Decide whether the labels of unfaded fields change with it. If they do, it is a schema version bump (see `LABEL_COST`'s doc).
- Then take the warning out of `sim/scenarios/random_field.py`'s docstrings and design 57 §3.

Until then, do not train on labels generated from a faded field. Found while building wf-fad3 (PR 485).

## Summary of Changes

Every channel now answers `average_delivery(tx, rx, change_db=0.0)`
(`channel.Averaging`): `PerfectWire` 1, `FreeSpacePathLoss` delivery at its
mean signal inside `max_range_m`, `TerrainMasked` its base's with the ridge's
loss passed in (`channel.py:345`), `EarthOccluded` 0 when blocked, and
`Faded` its shadow kept and fades averaged (`fading.py:252`).
`Simulation.average_delivery` (`scenario.py:1597`) answers it per linked pair
and raises `TypeError` for a channel that cannot average rather than fall back
on one sample. `generate.channel_graph` reads it (`generate.py:75`), which
`generate._sample` calls for every `sample_instant`/`sample_attacked`
(`generate.py:210`), so `wayfinder-ml generate` labels every field from it.

Unfaded labels change too (the one sample carried the radio's 1.5 dB per-frame
noise), so `SCHEMA_VERSION` is 4. The warnings in `random_field.py` and
design 57 §3 are gone. Re-measuring the README tables built on version 3
labels is wf-6wqg.
