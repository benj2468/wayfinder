---
# wf-cr8r
title: 'test(red-team): a calm lora link loses its route when the members send in lockstep'
status: todo
type: task
priority: low
tags:
    - area::sim
    - area::routing
created_at: 2026-12-29T14:45:59Z
updated_at: 2026-12-29T15:03:17Z
---

🤖 **security-engineer**: found while repairing `attack_outsider_from_range_spends_airtime`. Simulation only.

Two members share a LoRa link. `field` sends data to `hq`, misses several of `hq`'s adverts in a row, and loses its route. From then on its data never leaves `field`, until it has a route again.

**No attacker is needed.** Seed 19 does it with no flood. Seeds 24 and 89 do it only after a flood (20 Hz from 1500 m), and those three are all the seeds known to do it.

| seed | flood | last `hq` advert heard | adverts then missed | route lost | delivery, 190 to 250 s | lost frames, and how many `hq`'s own transmission overlapped |
|---|---|---|---|---|---|---|
| 19 | none | 59 s | 3 | 241 s | 70% | 9, 4 |
| 24 | none | 161 s | 2 | never | 90% | 3, 3 |
| 24 | 20 Hz | 34 s | 4 | 216.5 s | 67% | 10, 2 |
| 89 | none | 167 s | 1 | never | 93% | 2, 2 |
| 89 | 20 Hz | 40 s | 4 | 222.5 s | 53% | 14, 2 |

## Cause

The route is lost 182 s after the last advert heard, in all three cases. The next-hop proof is valid throughout.

On seed 19 `field` was sending its own data each time one of the three adverts arrived, and a half-duplex radio cannot hear while it sends. The two members' tick grids line up, so it happens again and again (`QuietMinuteLost`).

On seeds 24 and 89 the members' own data cost `field` three of the four adverts. The flood covered the other one, which is heard when there is no flood.

## Decision

This is a simulator timing question, not an attack and not a routing bug. Both engines send only on a node's tick, which is what design 50 (wf-g2xw) replaces. The route ages out as designed when no advert is heard.

## To do

When the red-team battery moves to design 50's timing (its third PR), run seeds 0 to 99 of the airtime case with and without the flood. If no calm seed loses its route, close this. If one still does, the cause is not the tick grid, and it becomes a routing bug.
