---
# wf-fl3r
title: 'feat(routing): drop silent routes sooner on a mesh that moves'
status: draft
type: feature
priority: low
tags:
    - agent::routing
created_at: 2026-12-24T01:30:00Z
updated_at: 2026-12-31T13:54:00Z
---

🤖 **routing-engineer**: from design 62 §6.5. A silent route is never dropped before `6 × est`. In the simulator, a floor of `3 × est` against 6, on deep fields 0-39:

- working routes: +1.9 ±1.0 points on still fields, +3.7 ±1.0 at 20 m/s;
- new links that lose their route: 7.8% of runs against 4.0% at 35% loss, 21.5% against 14.8% at 50%;
- mature routes are dropped in as little as half of today's time, which design 62 §2 rules out.

So it suits a mesh that moves and hurts one that is only lossy. A later design should find a signal that tells them apart, or make the floor a setting. Those gains are in *working* routes with no traffic; with real packets on fields 40-79 delivery was +0.5 ±0.8 (still) and +2.1 ±1.2 (20 m/s) against `main`. Measured with sinking at 6; repeat it with sinking at 3.
