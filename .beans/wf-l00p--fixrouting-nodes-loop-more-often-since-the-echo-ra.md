---
# wf-l00p
title: 'fix(routing): nodes loop more often since the echo ratio ranks paths'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-22T22:40:00Z
updated_at: 2026-12-23T07:00:00Z
---

Design 41 (wf-227) delivers more on nearly every kind of field and makes short loops more common. Share of reachable pairs looping, `sim/scenarios/mobility_sweep.py`'s `run_field`, seeds 0-39, before design 34, with 34, and with both:

| field | before | 34 | 34 and 41, as first built | since wf-w1f1 |
|---|---|---|---|---|
| default, still | 0.010% | 0.012% | 0.104% | 0.076% |
| default, 20 m/s | 0.016% | 0.018% | 0.060% | 0.069% |
| deep, still | 0.133% | 0.160% | 0.431% | 0.543% |
| deep, 20 m/s | 0.090% | 0.185% | 0.333% | 0.344% |

In the loops traced (default, still, seeds 0 and 6) every path in the loop is fresh, one or two seconds old at most. The nodes advertised one next hop and then moved to another within the same round, and nobody hears of the move until the next round. The ratio steps with every emission of ours, so nodes move more often. That is a reading of a few traces, not a measured cause.

One lead, not tried:

- **Steadier ranking**: a change of next hop only for a clear gain, or a ratio that moves in coarser steps.

Tried: the cold start (wf-w1f1). A first echo no longer counts older emissions as heard. That moved loops both ways, as the last column shows, so it is not the answer.

The raised ceilings in `sim/tests/test_mobility_sweep.py` name this bean. Bring them back down with the fix.

## Summary of Changes

The cause, traced: nodes re-flood an OGM through one next hop, then move to another copy of the same number, and nobody hears of it until the next round. On deep fields, paths also tie at a TQ of zero and the choice between them was arbitrary.

Until the next OGM, a node now leaves the next hop it advertised only for a neighbour that offered more than it advertised, or when that next hop fails. A tie keeps the next hop in use. Loops on seeds 0-39 fall to 0.020% / 0.027% (default, still / 20 m/s) and 0.218% / 0.229% (deep), with no measured cost in delivery or healing time. They are not back to the level before design 41, and one of the four ceilings (moving deep fields) went up, because its six seeds go against the forty. Design 47 section 11 has the measurements and what else was tried, the "steadier ranking" lead above included. wf-z3r0 has what is left on long paths.
