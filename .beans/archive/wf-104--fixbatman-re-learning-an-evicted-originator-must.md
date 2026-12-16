---
# wf-104
title: 'fix(batman): re-learning an evicted originator must not reset trickle'
status: completed
type: bug
priority: high
tags:
    - 'area::routing'
    - 'effort::M'
created_at: 2026-10-18T23:21:56Z
updated_at: 2026-11-07T17:13:36Z
---

## Problem

Once a mesh outgrows the router's originator table (128 entries on the default profile), it collapses instead of degrading.

- Routers evict the least-recently-heard originator to make room, then hear it again a moment later.
- `libs/batman/src/engine.rs` (~L1551) treats every re-learned originator as new: `if is_new_orig { self.topology_changed = true; }`, which resets Trickle to its fastest interval.
- With every router churning, every router stays pinned at `i_min`.

PR #98's Trickle fixes (a reset no longer postpones a fire already due, and repeated resets cannot starve a node's own advert) addressed starvation, not this cause. The results published with that PR (`www/sim/data/scale.json`, `sim/scenarios/scale.py`) still show:

| nodes | delivery | control traffic |
|---|---|---|
| ≤ 128 | ≥ 99% both ways | linear per node |
| 132 | 79% | |
| 144 | 36% | 6× (27 → 163 frames/s per node) |

`scale.py`'s own docstring names the fix direction: the router should not treat re-learning an evicted originator as an inconsistency.

`sim/tests/test_scale.py` pins only the healthy side (49 nodes), so nothing fails when the edge regresses.

## Fix

- Re-learning an originator that was evicted for capacity must not set `topology_changed`. A genuinely new originator, and a lost route via `purge_stale`, still reset Trickle.
- Tests, red first:
  - a Rust test in `batman` with more than `MAX_ORIGINATORS` originators asserting Trickle is not held at `i_min`;
  - a sim test pinning delivery past the table edge;
  - a `just sim-export` rerun to refresh the published page.
- Optional follow-up: alarm on sustained capacity eviction, so an operator learns the profile is too small.

---

_Migrated from GitHub issue [#104](https://github.com/benj2468/wayfinder/issues/104), opened by benj2468._
