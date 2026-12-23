---
# wf-t1ck
title: 'chore(sim): move crowded_lora to arrival timing'
status: todo
type: task
priority: low
tags:
    - area::sim
created_at: 2026-12-23T01:00:00Z
updated_at: 2026-12-23T01:00:00Z
---

Design 50 §4 held `sim/scenarios/crowded_lora.py` on tick timing because arrival timing more than halved its delivery. Design 60 fixed the cause (wf-qbii), and `test_arrival_timing_delivers_what_tick_timing_does` pins it. Switch `TIMING`, re-pin the sweep's tests, drop the older-timing sentence from its showcase text, and regenerate its showcase data, stating each headline before and after.
