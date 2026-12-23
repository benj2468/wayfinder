---
# wf-0vwm
title: 'fix(routing): a dead relay still wins the route back in the seconds after it dies'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-23T01:15:14Z
updated_at: 2026-12-23T15:50:00Z
---

🤖 **ml-engineer**: measured in the browser sandbox while re-checking #507, on `www/sim/sandbox/presets/kill-a-relay.json` (the failover grid, n12 powered off at 60 s), on `main` at 5fdb215 merged with #507's MAC numbering (merge 6deb410). That base has #500's late-path ranking, #502's echo ratio and #509's random wait before answering an OGM; neither of the last two stopped it.

After the kill, on seeds where n12 did **not** carry the stream at 59 s, the dead n12 still wins the route back in the next seconds. Of seeds 0-79, n12 carried the stream at 59 s on 49; of the other 31, the stream names n12 again at some second in 61-64 s on 22. Seeds 0-9: seed 4 (team-n22-n11-n10-hq at 59 s) takes n12 at 61-62 s, seed 7 at 61 s; their delivery over the 10 s after the kill is 0.79 and 0.78, where seed 1, which never goes back to n12, delivers 1.00. Seed 46 is the longest, back on n12 from 61 s to 64 s. So a dead relay that was not carrying the stream costs it 1-4 s, the wf-166 behaviour, in the window just after the death. The cause is not known: one guess is that #500 does not yet count the dead path as late in its first seconds, but that has not been checked.

Not yet checked in the Python lab (`sim/scenarios/failover.py`) on its seeds; that is the first thing to do, to rule out a sandbox-only cause. Per-second probe: snapshot each second 59-70 s and print `streams[0].path` and delivery (`libs/wayfinder-sandbox/tests/presets.rs` helpers).

**Re-measured** on `main` at 78cec435, which adds #514's hold on the next hop a node advertised, with the same preset, seeds and rule: n12 carries the stream at 59 s on 53 of seeds 0-79, and of the other 27 the stream names n12 again at some second in 61-64 s on 12 (it was 22 of 31). So it is rarer and still happens. The per-seed examples above were not re-run.
