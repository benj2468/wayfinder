---
# wf-g8wy
title: 'fix(routing): neighbours that route through a node hide the way round its dead next hop'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-25T17:41:25Z
updated_at: 2026-12-25T21:01:28Z
---

🤖 **ml-engineer**: found with `sim/scenarios/valley_rescue.py` on `main` at e492e170. With keep-alives every second, a node whose next hop has died can go on sending into it for 15 to 20 s although it already knows the next hop is dead and has neighbours with a working path.

To see it: `run_rescue("two gateways, keep-alives", seed, mac_seed=seed)` on seeds 15 and 35 (box-1 dies at 120 s; the call is silent for 20.5 s and 19.1 s, where the standby alone accounts for 3.6 s).

**What happens on seed 35.** e1 reaches box-2 through box-1. Its neighbours e2, e5 and e6 also hear other ways to box-2, and e5 is in direct range of it, but e1's offer has the best TQ (180 at e1), so all three route through e1.

1. At 120 s box-1 dies. e1 hears no more keep-alives from it.
2. At 122.97 s box-2's next OGM (number 22) reaches e5, e2 and e6 another way. Each re-floods it stamped with its own next hop, which is still e1.
3. e1 reads each stamp as "your route runs through me", drops the copy, and withdraws the older path through that neighbour (`withdraw_echoed_path`). In 4 ms it goes from three paths to one: the one through the dead box-1, at its old TQ of 180.
4. With one path left there is nothing to prefer over it. e1 also re-floods none of these numbers, so its neighbours only leave it once their path through it has been silent for three intervals. e5's first unstamped copy arrives at 142.6 s, and e1 switches at once.

So each rule does its job and together they hold a dead route in place. e1 has the knowledge that would end it (`keepalive_missed`) and never passes it on.

**Ideas, none tried.** e1 could tell its neighbours when its only live path to an originator is gone, for example by re-flooding the OGM it is dropping as an echo with a TQ of 0, or its neighbours could stop routing through a node that is absent from the newest number sooner when another path carries that number. Withdrawing fewer paths in step 3 would bring back the loop of wf-286.

How often: of 40 seeds, 11 had extra loss after the standby had taken over with adverts alone, and 4 with keep-alives (15, 27, 28 and 35). Only 15 and 35 were traced to this. 27 and 28 lose their packets in routing loops instead, 38 s of them on seed 27 (from about 124 s, between e1, e5 and e6), which may be wf-wkph or the other side of this one.

## Summary of Changes

A node whose next hop has missed its keep-alives now re-floods the OGM a neighbour echoed to it, at TQ 0, instead of dropping it in silence (`dead_route_owes`, `libs/batman/src/engine.rs:2439`, called from `handle_ogm` at line 1941). The neighbour then takes one of its other paths. Without keep-alives nothing changes.

- Seeds of `valley_rescue.py`: 35 went from 19.1 s of silence to 3.7 s, 15 from 20.5 s to 15.2 s. What is left of 15 is mostly the time to notice: lost heartbeats had stretched the interval its next hop is judged by.
- Seed 27 still loses 42.5 s to a loop: e1 and e5 each hold the other's old route. Traced in wf-laeb. It is not wf-wkph.
- Tried and dropped: keeping an echoed path at TQ 0 instead of withdrawing it (better on 40 seeds, worse on 80 others), and letting a neighbour that leaves offer its new route at once (no change).
