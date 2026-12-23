---
# wf-0vwm
title: 'fix(routing): a dead relay still wins the route back in the seconds after it dies'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-23T01:15:14Z
updated_at: 2026-12-23T01:15:14Z
---

🤖 **ml-engineer**: measured in the browser sandbox while re-checking #507, on `www/sim/sandbox/presets/kill-a-relay.json` (the failover grid, n12 powered off at 60 s), on `main` at 9f69be9 with #500's late-path ranking and wf-dfgp's MAC numbering.

The stream's route moves between near-equal paths about once a second before the kill. After it, on seeds where n12 did not hold the route at 59 s, the dead n12 still wins it back: seed 6 takes team-n12-n01-hq at 61-62 s (delivery 0.60, 0.00 in those seconds), seed 8 at 61 s (0.00 the second after), seed 9 from 60 s to 63 s (0.00 for four seconds). Delivery in the 10 s after the kill on seeds 0-9: 0.80, 0.81, 0.97, 0.99, 0.98, 0.99, 0.80, 0.99, 0.89, 0.60. So a dead relay that was not carrying the stream costs it up to 4 s, the wf-166 behaviour, in the window just after the death. The cause is not known: one guess is that #500 does not yet count the dead path as late in its first seconds, but that has not been checked.

Not yet checked in the Python lab (`sim/scenarios/failover.py`) on its seeds; that is the first thing to do, to rule out a sandbox-only cause. Per-second probe: snapshot each second 55-66 s and print `streams[0].path` and delivery (`libs/wayfinder-sandbox/tests/presets.rs` helpers).
