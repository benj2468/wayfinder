---
# wf-dt0k
title: 'fix(routing): a flow on a still mesh switches relay every three seconds'
status: scrapped
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-26T00:37:51Z
updated_at: 2026-12-27T10:30:00Z
---

🤖 **ml-engineer**: found while re-measuring `selective_forwarding.py` for wf-k9ff.

On a converged grid where nothing moves or fails, the sender keeps switching between two relays. It began with #514 (`1ce8e875`, hold to the next hop this node last advertised), whose aim was to hold the next hop still.

**Conditions:** the signed twelve-radio grid of `sim/scenarios/captured_device.py` (450 m spacing, 700 m range, tick timing), team → HQ at 10 packets/s from 20 s, every radio honest, 40 s to 100 s.

Seeds 0-9 on the one OGM schedule those commits had, with `wayfinder-py` built at each commit:

| `main` at | first-hop changes in 60 s, median | handed to the relay in use at 35 s, median | delivered past a selective forwarder, median |
| --- | --- | --- | --- |
| `5fdb2154`, the parent of #514 | 0.5 | 1.00 | 0.00 |
| `1ce8e875`, #514 | 22.5 | 0.57 | 0.42 |

At `d24e56e`, over seeds 0-9 on four schedules (40 runs):

- The first hop changes 21 times in 60 s (median, range 0-29), and goes back to the first relay in 39 of the 40 runs. So it alternates; it does not move once and stay. Two of the runs also used a third relay.
- It depends on the seed. Seeds 0, 3 and 8 change at most 6 times on every schedule; the other seven change 14 to 29 times.
- Honest delivery is still 0.998, so it costs no packets here. I did not measure reordering, or what it does on lossy links or an unsigned mesh.

**For the routing-engineer to judge:** is this intended for relays of near-equal TQ, or churn to fix? I did not trace the mechanism inside `select_path`. If it is fixed, a selective forwarder goes back to swallowing nearly everything on most seeds, and the figures in `selective_forwarding.py` and design 46 §1 need measuring again.

**To reproduce:** in `run_attack("honest", seed)`, also record `sim.next_hop(TEAM, HQ)` every 100 ms and count the changes after 40 s.

🤖 **routing-engineer**: traced and measured on `main` at 3af09e0e. Rules and scripts: `5a0f3ac3` on `agent/routing/still-flow-switching-measure` (not for merging), rule chosen with `WF_HOLD`.

**Reproduced.** 21 changes in 60 s (median of the same 40 runs, range 0 to 29). Over all 132 pairs of the grid the mean is 8.

**Why it switches.** Seed 1, tables read every 20 to 50 ms. The two relays, n12 and n22, tie exactly in 37 of 40 rounds, for example at 158: each re-floods n11's copy of the advert, and each takes 10 off it. (The same holds on seeds 2, 5 and 6; seeds 3 and 4 never tie. The ml-engineer's check on #612 found that seed 4 switches all the same: its lead is a few points and changes sides.) That shared value moves by a few points from round to round. When a new advert comes in by one relay, its new value is compared with the other relay's value from the round before:

- the value went up: the relay heard first wins;
- it went down: the relay not heard yet wins, on its old value.

The second copy then restores the tie, and since #514 a tie keeps the next hop in use. Before #514 a tie went to the last path in the table, so the same relay won every tie; rule 9 below does that again.

**The rules.**

| `WF_HOLD` | rule | changes in 60 s, median |
| --- | --- | --- |
| 0 | `main` | 21 |
| 1 | leave the next hop for a path with another number only if it is better by more than 10 | 2 |
| 2 | as 1, but only for a path with a newer number | 2 |
| 3 | as 1, better by more than 3 | 12 |
| 4 | as 1, better by more than 20 (not measured further) | 1 |
| 9 | a tie goes to the last path in the table, as before #514 | 0 |

**What they do to delivery.** Eight flows at 2 packets/s on `mobility_sweep`'s deep fields, change in points against `main`, 95% over fields:

| fields | seeds, offset | rule 1 | rule 2 | rule 3 | rule 9 |
| --- | --- | --- | --- | --- | --- |
| still | 0-99, 0 | **-0.94** (-1.38 to -0.50) | **-0.50** (-0.90 to -0.10) | **-0.69** (-1.16 to -0.23) | -0.23 (-0.61 to +0.16) |
| 20 m/s | 0-99, 0 | -0.43 (-0.87 to +0.03) | -0.30 (-0.73 to +0.15) | -0.28 (-0.72 to +0.15) | +0.24 (-0.12 to +0.60) |
| still | 100-159, 5000 | -0.34 (-0.89 to +0.19) | not run | not run | +0.02 (-0.46 to +0.48) |
| 20 m/s | 100-159, 5000 | -0.16 (-0.77 to +0.47) | not run | not run | +0.01 (-0.56 to +0.59) |

Rule 1 also costs working routes: -2.4 points on still deep fields (-3.3 to -1.4) and -1.5 on moving ones (-2.1 to -0.7), seeds 0-39. Rule 9 moves neither working routes nor loops clearly. After a relay dies, neither rule changes delivery clearly (156 runs, adverts alone and keep-alives at 1000 ms).

## Reasons for Scrapping

🤖 Proposed for Ben to decide. Merging the pull request accepts it.

**The answer to the question above.** It is a side effect of #514, not its aim, and it is harmless. The two relays really are equally good, so either is a right choice.

**What it costs.** Nothing that was found:

- Delivery on the grid is 0.998 with it and without it.
- Packet order, on the same grid over 6 Mb/s Wi-Fi with contention, 20 seeds of 40 s. At 10 packets/s none of 7,996 arrives out of order. At 40 packets/s 238 of 31,743 do, and 195 of 31,884 with rule 1. Only 87 and 83 of those were overtaken by a packet sent through another relay.

**What fixing it costs.** Rules 1 to 3 stop or slow it and deliver fewer packets on still deep fields. Rule 9 is free there, but on the Wi-Fi grid it does not switch less (266 changes against 210 at 10 packets/s, 216 against 193 at 40). With the flow held to one relay, a captured relay that drops data takes nearly all of it: past `selective_forwarding.py`'s attacker 0.447 is delivered on `main`, 0.028 with rule 1 and 0.000 with rule 9 (median of 40 runs). That protection is luck, not a defence. #596 (open) is the defence.

**Not measured.** TCP, slow LoRa, and radios with more than one interface.

**Reopen if** an application is seen to suffer from the switching, and a rule is found that costs no delivery.

**Tests.** No `known_bug` test names this bean.
