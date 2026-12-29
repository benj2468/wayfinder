---
# wf-qn7w
title: 'fix(routing): lost delivery reports must not raise the alarm'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-23T21:54:52Z
updated_at: 2026-12-23T21:54:52Z
parent: wf-7m5g
---

A source judged a frame lost when no report covered it for two report periods. Reports are lost like any other frame, so two missing in a row on a flow that delivered everything looked like a dropper. Found by the ml-engineer's review of PR 524: the router's ratios ran below the simulator's reference on lossy fields. The reference assumes every report arrives.

On 39 simulated fields with no attacker, the router's own alarm rose on 9, including 3 of the 26 that delivered 90% or more. One delivered 98%.

## Summary of Changes

- The timeout is four report periods (`TIMEOUT_PERIODS`), in the router and in `wayfinder_sim.delivery`. The router now alarms on 4 of the 39 fields, and on none of the 26.
- Every attack flagged before is still flagged. A total dropper takes longer to show: about 8 s instead of 6.5 s at 10 pkt/s, 32 s instead of 24 s at 1 pkt/s.
- `sim/scenarios/delivery_reports.py` also reads the real router on the honest fields, so design 46 §3.5 no longer rests only on lossless reports.

Tried and not chosen: letting a late report correct the ratio (no fewer alarms), and waiting for two or three bad windows in a row (as few alarms, but a relay dropping half took up to 36 s to flag, or was missed).
