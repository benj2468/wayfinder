---
# wf-l0ra
title: 'fix(routing): longer routes cost a crowded lora channel a little delivery'
status: todo
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-22T23:05:00Z
updated_at: 2026-12-22T23:05:00Z
---

With design 41 (wf-227), `sim/scenarios/crowded_lora.py`'s field with adverts every 300 s delivers 0.5, 0.9 and 1.0 points less at 4, 8 and 14 sensors (30 seeds each, tick timing; the last interval crosses zero; measured since wf-w1f1, before it 0.8, 2.0 and 1.0). With adverts every 60 s nothing changes. The mesh sends the same number of adverts and echoes either way, but 30%, 56% and 13% more data frames: readings take more hops. Whether the extra hops cost the delivery, by colliding on the one shared channel, is not checked.

An idea, not tried: a per-hop penalty that reflects airtime on a shared slow channel. Weigh it against the gain the same detours bring elsewhere (design 41 §11).
