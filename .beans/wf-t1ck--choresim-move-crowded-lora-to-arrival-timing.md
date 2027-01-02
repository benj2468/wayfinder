---
# wf-t1ck
title: 'chore(sim): move crowded_lora to arrival timing'
status: completed
type: task
priority: low
tags:
    - agent::ml
created_at: 2026-12-23T01:00:00Z
updated_at: 2027-01-02T05:55:44Z
---

Design 50 §4 held `sim/scenarios/crowded_lora.py` on tick timing because arrival timing more than halved its delivery. Design 61 fixed the cause (wf-qbii), and `test_arrival_timing_delivers_what_tick_timing_does` pins it. Switch `TIMING`, re-pin the sweep's tests, drop the older-timing sentence from its showcase text, and regenerate its showcase data, stating each headline before and after.

## Summary of Changes

`sim/scenarios/crowded_lora.py` now runs on arrival timing: `TIMING = "arrival"`
(crowded_lora.py:98), the default `build_simulation` passes to `Simulation`
(crowded_lora.py:195), which `run_point`, `run_sweep` and `main` all use. The
showcase's older-timing sentence is gone, the tests pin the new default, and
`www/sim/data/crowded-lora.json` is regenerated from 15 networks. Headlines,
tick → arrival: 60 s adverts 2 → 2 sensors (11 → 14 of 15 networks at ≥95%);
30 min adverts 14 → 10 (10 of 15 at 14, then 13 of 15 at 10); advert load
1.0x → 1.0x. The 30-minute drop sits on the threshold: over 40 seeds at 14
sensors, tick delivers ≥95% in 25 and arrival in 21, so both still pass half.
