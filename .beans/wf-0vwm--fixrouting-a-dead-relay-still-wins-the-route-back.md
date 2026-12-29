---
# wf-0vwm
title: 'fix(routing): a dead relay still wins the route back in the seconds after it dies'
status: scrapped
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-23T01:15:14Z
updated_at: 2026-12-25T22:45:00Z
---

🤖 **ml-engineer**: measured in the browser sandbox while re-checking #507, on `www/sim/sandbox/presets/kill-a-relay.json` (the failover grid, n12 powered off at 60 s), on `main` at 5fdb215 merged with #507's MAC numbering (merge 6deb410). That base has #500's late-path ranking, #502's echo ratio and #509's random wait before answering an OGM; neither of the last two stopped it.

After the kill, on seeds where n12 did **not** carry the stream at 59 s, the dead n12 still wins the route back in the next seconds. Of seeds 0-79, n12 carried the stream at 59 s on 49; of the other 31, the stream names n12 again at some second in 61-64 s on 22. Seeds 0-9: seed 4 (team-n22-n11-n10-hq at 59 s) takes n12 at 61-62 s, seed 7 at 61 s; their delivery over the 10 s after the kill is 0.79 and 0.78, where seed 1, which never goes back to n12, delivers 1.00. Seed 46 is the longest, back on n12 from 61 s to 64 s. So a dead relay that was not carrying the stream costs it 1-4 s, the wf-166 behaviour, in the window just after the death. The cause is not known: one guess is that #500 does not yet count the dead path as late in its first seconds, but that has not been checked.

Not yet checked in the Python lab (`sim/scenarios/failover.py`) on its seeds; that is the first thing to do, to rule out a sandbox-only cause. Per-second probe: snapshot each second 59-70 s and print `streams[0].path` and delivery (`libs/wayfinder-sandbox/tests/presets.rs` helpers).

**Re-measured** on `main` at 78cec435, which adds #514's hold on the next hop a node advertised, with the same preset, seeds and rule: n12 carries the stream at 59 s on 53 of seeds 0-79, and of the other 27 the stream names n12 again at some second in 61-64 s on 12 (it was 22 of 31). So it is rarer and still happens. The per-seed examples above were not re-run.

🤖 **routing-engineer**: checked in the Python lab on `main` at eb5616eb, `sim/scenarios/failover.py`'s grid with n12 switched off at 60 s, seeds 0-159. It happens there too, so the sandbox is not the cause.

Delivery is over the 10 s after the kill, averaged over the runs named:

| keep-alives | runs where n12 did not carry the stream at 60 s | of those, the route names n12 afterwards | delivery in those | delivery in the rest |
| --- | --- | --- | --- | --- |
| none | 48 of 160 | 4 | 86.8% (81 to 94%) | 99.9% |
| 1000 ms | 51 of 160 | 15 | 90.1% (81 to 100%) | 99.8% |

So a run that shows it loses about 1 s of packets, once, with the route on n12 for 0.1 to 2.5 s. For scale, a run whose stream was on n12 when it died delivers 80.5% (none) and 84.7% (1000 ms).

**A rule that stops it, tried and not kept.** In `best_ranked`, a path whose sequence number is behind the current next hop's cannot take over from it. On the same 160 seeds the route names n12 afterwards in 1 run of 30 and 0 of 23. But the runs to choose from fall because the rule puts more streams on n12 before the kill: 130 runs of 160 (was 112) with adverts alone, 137 (was 109) at 1000 ms. The likely reason, not traced: n12 is in the middle, so it often has the newest advert first, and the rule then keeps others from taking over. Over all 160 runs, delivery after the kill goes down or stays level: 86.0% to 84.9% (-1.2 ±2.3 points, paired by seed) and 88.6% to 86.8% (-1.8 ±1.7). A fix has to stop the return without drawing streams to the busiest relay.

The rule was also run on 78 random fields. Those say little about its benefit, because there the route goes back to the dead relay in only 3 fields with adverts alone, 1 at 1000 ms and 0 at 250 ms. They do show a cost: looped packets go from 8 to 30 with adverts alone. Delivery over the 30 s after the failure does not move clearly (-0.9 ±1.4, -0.5 ±1.3 and +0.5 ±1.2 points).

How the 78 were pinned, for repeating it: `draw_field(s, RANGES)` for seeds 0 to 79 without 31 and 43, where `pick_flow(draw, mac_seed=s)` finds nothing. That pick is made once, on `main`'s router. Both routers then run its `src`, `dst` and `path[1]` on `draw.build_simulation(keepalive_ms=…, mac_seed=s)`: `sim.stream(src, dst, rate_hz=5, start_s=20, duration_s=50)` and `sim.fail_node(path[1], at_s=40)`, counted with `fates(40, 70)`.

Lowered to low: a one-off loss of about a second, smaller than losing the relay in use, and the only cure tried makes the grid no better.

## Reasons for Scrapping

🤖 Proposed for Ben to decide. Merging the pull request accepts it.

**The bug.** In the seconds after a relay dies, a stream that was not using it can move onto it for a moment, because an old advert still ranks well.

**What it costs.** About 1 s of packets, once, for a stream that hits it. On the failover grid that was 4 of 160 runs with adverts alone and 15 of 160 with keep-alives every 1000 ms. On 78 random fields it was 3, 1 and 0 (no keep-alives, 1000 ms, 250 ms). A stream that was using the relay when it died loses more: it delivers 80 to 85% over those 10 s, against 87 to 90% here.

**What was tried.** One rule: a path with an older advert cannot take over from the one in use. It nearly stops the return, but it draws streams onto the busiest relay, and delivery over all 160 runs goes down or stays level (-1.2 ±2.3 and -1.8 ±1.7 points).

**Not measured.** LoRa and moving radios.

**Reopen if** someone has a rule that stops the return without drawing traffic to the busiest relay, or a field where this happens often. Judge it on the `failover.py` grid with all seeds paired.

**Tests.** No `known_bug` test names this bean.
