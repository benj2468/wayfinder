---
# wf-fad3
title: 'feat(sim): give links shadowing and multipath that last'
status: completed
type: feature
priority: high
tags:
    - 'area::sim'
created_at: 2026-12-22T18:32:00Z
updated_at: 2026-12-22T19:10:00Z
---

Every frame draws its own 1.5 dB of noise, so a link's past says nothing about its future and links that share a place do not fail together. Models are about to be trained on this simulator (Ben, 2026-12-22), and need both.

## Summary of Changes

- `wayfinder_sim.fading.Faded` adds shadowing tied to the place and Rician multipath tied to the instant, off by default. Design 57.
- `draw_field(seed, fading=FadingRanges())` draws them per seed, and `random_field.py:build_faded_simulation` is the ready-made episode.
- Not done: fitting any of it to one of our radios (wf-tru5), and the browser sandbox.
