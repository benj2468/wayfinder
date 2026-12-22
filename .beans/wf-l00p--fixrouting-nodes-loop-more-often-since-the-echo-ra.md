---
# wf-l00p
title: 'fix(routing): nodes loop more often since the echo ratio ranks paths'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-22T22:40:00Z
updated_at: 2026-12-22T22:40:00Z
---

Design 41 (wf-227) delivers more on nearly every kind of field and makes short loops more common. Share of reachable pairs looping, `sim/scenarios/mobility_sweep.py`'s `run_field`, seeds 0-39, before design 34, with 34, and with both:

| field | before | 34 | 34 and 41 |
|---|---|---|---|
| default, still | 0.010% | 0.012% | 0.104% |
| default, 20 m/s | 0.016% | 0.018% | 0.060% |
| deep, still | 0.133% | 0.160% | 0.431% |
| deep, 20 m/s | 0.090% | 0.185% | 0.333% |

In the loops traced (default, still, seeds 0 and 6) every path in the loop is fresh, one or two seconds old at most. The nodes advertised one next hop and then moved to another within the same round, and nobody hears of the move until the next round. The ratio steps with every emission of ours, so nodes move more often. That is a reading of a few traces, not a measured cause.

Two leads, neither tried:

- **Steadier ranking**: a change of next hop only for a clear gain, or a ratio that moves in coarser steps.
- **Cold start**: a neighbour's first echo counts every older emission as heard, so a link heard by luck ranks as clean for a round or more. `test_a_converged_static_line_holds_only_working_routes` is a three-node field where the end radios do this, small enough to trace.

The raised ceilings in `sim/tests/test_mobility_sweep.py` name this bean. Bring them back down with the fix.
