---
# wf-wkph
title: 'fix(routing): a flow can loop for ten seconds with keep-alives on'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-24T03:16:19Z
updated_at: 2026-12-24T03:16:19Z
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
