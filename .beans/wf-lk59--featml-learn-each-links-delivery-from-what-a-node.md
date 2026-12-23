---
# wf-lk59
title: 'feat(ml): learn each link''s delivery from what a node hears'
status: completed
type: feature
priority: normal
tags:
    - area::ml
    - effort::L
created_at: 2026-12-22T20:05:00Z
updated_at: 2026-12-23T09:00:00Z
---

Stage 1 of design 59 (§3.2): a small recurrent model that estimates the share of frames a neighbour receives, used in place of design 41's counted echo ratio. It is worth building in Rust only if it beats the counted ratio live (§4).

Needs design 41 in the router first (wf-227): its echo bits are the main input, and it is the baseline to beat.

## Summary of Changes

Measured inside the simulated router against design 41's echo ratio, and not built. On fresh fields it gains only where every node moves (+1.3 points), a curve on signal quality alone does as well (+1.8), and that curve is the simulator's own definition of signal quality: a radio that reads 6 dB high takes most of the gain away. Design 59 section 10 has the numbers. The code is `link_in_router.py` on `agent/ml/steering-experiment`. wf-m0vq has the lead that came out of it.
