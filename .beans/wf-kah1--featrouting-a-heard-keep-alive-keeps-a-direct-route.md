---
# wf-kah1
title: 'feat(routing): keep a direct route while its neighbour''s keep-alives are heard'
status: todo
type: feature
priority: normal
tags:
    - area::routing
created_at: 2026-12-23T16:40:00Z
updated_at: 2026-12-23T16:40:00Z
---

🤖 **routing-engineer**: Part B of design 62, after Part A (wf-q7ne). Today a direct route is dropped when its OGMs are lost, even while the neighbour's keep-alives arrive. In the simulator, on a 35% loss link with 5 s keep-alives, keeping it cuts new links that lose their route from 5.8% to 0.8% (38% on `main`).

**Condition for building it (design 62 §10.3):** on still deep fields 200–399 of `mobility_sweep` with 0.5 s keep-alives, *working* for A + B against A, paired by field, has a 95% interval that stays above −0.5 points. Otherwise do not build it, and take the numbers to Ben.
