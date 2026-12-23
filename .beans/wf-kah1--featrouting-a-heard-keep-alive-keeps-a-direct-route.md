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

Before merging, re-run design 62 §6.4 on more still deep fields: this part reads −0.7 points (±1.0) there, which is not significant but is the one figure that leans the wrong way.
