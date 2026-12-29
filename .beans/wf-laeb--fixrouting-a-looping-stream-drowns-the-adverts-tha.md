---
# wf-laeb
title: 'fix(routing): a looping stream drowns the adverts that would end the loop'
status: completed
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-25T23:52:02Z
updated_at: 2026-12-27T18:00:00Z
---

🤖 **routing-engineer**: found while finishing wf-g8wy. Simulation only.

**To see it:** `run_rescue("two gateways, keep-alives", 27, mac_seed=27)` in `sim/scenarios/valley_rescue.py`. box-1 dies at 120 s. The call is silent for 42.5 s, the worst of 40 seeds.

**What happens.** Only e5 can hear box-2, over a link that delivers 99.99% of frames when nobody else is sending.

1. e5 does not hear box-2's advert 20 at 109.2 s. It holds advert 19 from box-2 itself, and 20 from its neighbours. From e1 it is offered at TQ 161, from before box-1 died.
2. At 123.75 s e5's direct path has aged enough to lose to that offer, and e5 moves to e1.
3. At 128.85 s e1 drops its dead path through box-1 and moves to e5's old offer, TQ 151. A relay does not hand a packet back to the radio it came from, so e1 sends by e6, and packets go e5, e1, e6 and round again.
4. The call sends 10 packets a second, and each goes round until its 50 hops are used up. e1, e5 and e6 send about 2,300 frames in 5 s between them, where each sent about 60 before.
5. e6 and box-2 are out of each other's range, so neither waits for the other. e5 hears 1 to 5 of the 9 to 12 frames box-2 sends every 5 s. Six of box-2's adverts in a row, 21 to 26, are lost.
6. Any one of them would have ended the loop. 27 gets through at 162.5 s and does.

That the loop's own frames collide with the adverts is inferred from steps 4 and 5. No collision was traced.

**Not wf-wkph.** There every path has faded to TQ 0 and they tie. Here the paths are strong and old.

**One idea tried.** With 16 hops instead of 50 on every packet the router originates (`ttl: 50` in `libs/wayfinder/src/lib.rs`), seed 27 is silent for 18.8 s and delivers 69% while the box is down, not 29%. The other 39 seeds do not change by more than 0.3 s. Not kept: a mesh with paths longer than 16 hops would lose packets, and design 66 (#581) is about such paths. The loop itself stays.

**Other ideas, not tried:** drop a packet that this node has already relayed, or prefer a neighbour that offers the newest number once the next hop has died.

**How often:** 1 of these 40 seeds. Seed 28 lost packets to a loop before wf-g8wy too, and was not traced again.

## Summary of Changes

A relay remembers the last eight unicasts it sent on. One that comes back went round a loop, so the relay ranks the path it used below its others until the next OGM, and sends the packet by another path once. It drops a packet that comes back twice. Design 62 §3.3 has the rule, its limits and the measurements. The call on seed 27 is silent for 3.7 s, where it was 42.5 s. Simulation only.
