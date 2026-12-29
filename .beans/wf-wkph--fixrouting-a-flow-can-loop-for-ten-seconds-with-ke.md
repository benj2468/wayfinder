---
# wf-wkph
title: 'fix(routing): a flow can loop for ten seconds with keep-alives on'
status: completed
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-24T03:16:19Z
updated_at: 2026-12-27T17:59:42Z
---

🤖 **ml-engineer**: on main at dca87e0 (after wf-l00p's fix), `sim/scenarios/reroute_sweep.py` loses packets in routing loops in the 10 s before any radio is switched off. The stream sends 5 packets a second. Seeds 0-39, four OGM schedule draws, one flow a field; every run that lost any:

| seed | `--mac-offset` | keep-alive | looped, of about 50 sent | flow |
|---|---|---|---|---|
| 1 | 0 | 250 ms | 35 | n0 to n9 |
| 1 | 0 | 1000 ms | 2 | n0 to n9 |
| 28 | 5000 | 500 ms | 6 | n1 to n2 |
| 28 | 1000 | 1000 ms, 500 ms | 1, 1 | n1 to n2 |
| 18 | 1000 | 1000 ms | 4 | n3 to n4 |
| 2 | 5000 | 250 ms | 2 | n2 to n3 |

With adverts alone, none of these four draws loops in that window. Four re-rolls of the channel alone (fixed MACs) also show a few loops: seed 1 with adverts alone (2 packets), seed 27 at 500 ms (2), and seeds 2 (6) and 13 (4) at 250 ms.

Seed 1 is the one to trace. At 250 ms its flow has looped packets from 20.2 s to 48.0 s, mostly n6, n8, n4 and back to n6 (n0 is the source), and none is delivered in the 10 s window. The field is not still: n0, n3, n6 and n7 move, and the last link of the picked route (n3 to n9) only becomes usable around 30 s (noiseless delivery 0.19 at 20 s, 0.64 at 30 s, 0.95 at 40 s). In the other fields one or two radios move: n2 on seed 2, n2 and n7 on seed 18, n3 and n6 on seed 28. The six packets on seed 28 at 500 ms mostly bounce between n4 and n3.

Not known: whether keep-alives cause this or only change the dice, since one seed supplies most of it. To reproduce seed 1: `draw_field(1, RANGES)`, `pick_flow(draw, mac_seed=1)`, then `run_failure(draw, pick, keepalive_ms=250, mac_seed=1)`, and read `lost_before["looped"]`.

🤖 **routing-engineer**: traced on `main` at eb5616eb. Smaller than it was, still there. Seed 1 at 250 ms loses 9 packets to loops in the 10 s window (it was 35) and 34 from 20 s to 40 s. Seed 28 at offset 5000 no longer loops at 500 ms; the other rows give 0 to 2.

The recipe above no longer picks this flow: today `pick_flow` chooses n1 to n5 on seed 1, which does not loop. These numbers stream n0 to n9 by hand: `sim = draw.build_simulation(keepalive_ms=250, mac_seed=1)`, `sim.stream("n0", "n9", rate_hz=5, start_s=20, duration_s=20)`, run to 41 s, then `fates(30, 40)`. The other rows do the same with the flow in their row and `mac_seed` = seed + offset.

**The cause on seed 1.** For most of those packets every path to n9 has a TQ of 0: it has fallen to nothing over weak links, so all offers tie and say nothing about direction. n0 picks n2, n2 picks n8 and n8 picks n0, all on the same sequence number. The first three packets are different: they loop at a TQ of 7 to 25. Keep-alives are not the cause of the tie. Hardly anything reaches n9 there in any setting: 0 to 17 of 50 packets.

**A rule that stops it, tried and not kept.** `select_path` ignores a path at TQ 0 unless its next hop is the destination. Seed 1 goes from 34 looped packets to 3. On 78 random fields (the seeds and pinning are on wf-0vwm) nothing else moves clearly: delivery after the failure -0.1 ±0.6 points with adverts alone, +0.4 ±0.7 at 1000 ms, +1.0 ±0.8 at 250 ms, and before it -0.4 ±0.4 at 1000 ms. All loops together: 65 to 61. It would also refuse a sound route of more than 25 hops, since each hop takes 10 off a TQ that starts at 255.

What it does cost is airtime, since a looping packet is sent again until its TTL runs out. Lowered to low.

## Summary of Changes

Covered by the fix for wf-f4yk and wf-laeb: a relay that sees a packet come back leaves that path until the next advert and sends the packet another way once. No code was added for this bean.

Simulation, 20 s of traffic at 5 packets a second, `main` against that fix:

- Seed 1 at 250 ms, the case to trace: 19 of 100 packets loop, now 3. At 1000 ms, 7 and 4. The other five rows no longer loop on `main` either.
- 100 random fields, two OGM schedules, adverts alone and 250 ms keep-alives, the flow `pick_flow` chooses and first radio to last (792 pairs of runs): looped packets 47 to 21, runs with 5 or more 5 to 1, delivery 88.8% in both (+0.03 ±0.04 points), frames sent slightly fewer.

What is left is mostly one flow, n0 to n9 on seed 1. It has almost no path: at most 9 of 100 packets arrive in its worst remaining run, where 8 loop (6 before). `select_path` still picks between paths at TQ 0, as traced above, so a packet there can still go round before it is dropped. That remainder is wf-q0tr.
