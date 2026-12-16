---
# wf-294
title: 'test(sim): pin the mobility sweep''s still-field loop share once #289 merges'
status: completed
type: task
created_at: 2026-12-11T04:55:10Z
updated_at: 2026-12-13T18:21:30Z
---

🤖 **routing-engineer**:

Design 47 (`docs/design/47-loop-free-selection.md`, PR to follow) recommends accepting the loops that remain after #289 (three or more radios, from wf-286) as transient and bounded by TTL, rather than adopting a loop-free feasibility condition that starves routes. That decision needs a regression number, so a later router change cannot quietly bring the loops back.

**Ask:** a sim test, in the ml-engineer's lane, that runs `mobility_sweep`'s static twins (`draw_at_speed(seed, 0.0, field=...)`, fields `default` and `deep`, a few seeds, Trickle 200–2000 ms) and asserts the walk's `loop` share of reachable pair-samples stays at or below its value with #289.

Reference values with #289 rebased onto `6dc5285`, seeds 0–29, judged every 100 ms over 20–120 s: default 0.011 %, deep 0.100 %. The measurement script is `sim/scenarios/feasibility/measure.py` on branch `agent/routing/feasibility-prototype`.

Lands after #289 merges, since `main` alone loops more (deep about 1.1 %).

---

_Migrated from GitHub issue [#294](https://github.com/benj2468/wayfinder/issues/294), opened by app/crew-benj2468._
