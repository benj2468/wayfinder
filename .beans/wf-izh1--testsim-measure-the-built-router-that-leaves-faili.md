---
# wf-izh1
title: 'test(sim): measure the built router that leaves failing next hops'
status: completed
type: task
priority: normal
tags:
    - agent::ml
created_at: 2026-12-29T23:12:16Z
updated_at: 2026-12-31T19:29:48Z
parent: wf-7m5g
---

🤖 **routing-engineer**: `wf-mg58` built design 71 (`docs/design/implemented/71-route-around-failing-hops.md`). Its §4 and §5 were measured on a prototype. `wf-an5z` closes on the result of this.

The random fields alone are not enough: they showed neither problem the reviews of the design found. The run must include:

- the fields of design 71 §4, to 240 s
- the shared relay: three to six senders behind one relay, with reports lost and with a relay that loses 60% by chance. Count radio sends per packet and loops
- the waiting dropper, which passes reports only after it has carried 40 frames, and drops 25%
- the dropper that loses 3, and 4, of every 8 frames by number
- all of these with `timing="arrival"` too. With `timing="tick"` re-floods are not paced, and a dropper that always delivers the advert first keeps its route for good (design 71 §11)

Read the router's alarms from `driver.alarms()`. `record_alarms` in `delivery_reports.py` compares the ratio with 0.5 every 100 ms, so it misses some alarms the router raised: one about `n22` on seed 3 (`--mac-offset` 0) and on seed 0 (`--mac-offset` 1000).

`sim/scenarios/delivery_rank_shadow.py` and `delivery_reports.py` quote figures from routers that did not act on reports. Measure those again too, or say which router they are from.

**Measured so far** (`delivery_rank_shadow.py`'s fields, 25 to 89 s, seeds 0-19 on one OGM schedule): delivery from 70.2% to 74.2% with one captured relay that drops data, and from 36.0% to 43.4% with four. The honest arms are within noise.

The ml-engineer has offered to add the missing arms to `sim/` (#621).

**Shared relay, measured** (`sim/scenarios/shared_relay.py`, seeds 0-5, ebde41b9). Under `timing="arrival"` the rule costs 9-33% more radio sends with reports lost and 13-44% with the 60%-lossy relay , delivers the same, and loops up to 36 packets a run (0.30%) with three to six senders (`wf-zs1n`, design 71 §5's open case). Under `timing="tick"` it never moves a packet. Design 71 §4's 6-18% is not comparable: its prototype (`shared.py` on #621) ran under tick timing on a `shared_lan` with free-space path loss. §4's "no packet looped" on this layout was counted with `Flow.fate`, which calls a looped packet that arrived delivered, so it is a floor; the fields' 0.02-0.10% in §5 needs re-counting from `Flow.hops` too. Still to do: the fields to 240 s and the droppers by number on them, under arrival timing, and the figures in `delivery_rank_shadow.py` and `delivery_reports.py`.

**Chosen flow, measured** (`sim/scenarios/chosen_flow.py`, design 71 §5's two-relay layout, seeds 0-7 on `--mac-offset` 0 and 1000, 730 s, fb7fdf04). With tracking on, under `timing="arrival"`: M that waits 40 frames and then drops 4 of every 8 by number leaves the flow 63% delivered (59 to 69 over both draws), 3 of 8 70%, 25% by chance 80-81%, dropping nothing 100%; tracking off delivers 100% in every arm. Tick timing is within a point. §5's prototype measured 75%, 77% and 82%, so the price is up to 37 points on this layout, not 25. S alarms on M in 13 of 16 runs of the 4-of-8 dropper, which §5 expected to stay quiet, but that alarm is up for 7-9% of the run on average (23% at most) and S sends M 0 to 2% of the flow while it is; the three quarters M carries go to it while only N's alarm is up, §5's attack as designed. Nothing here for the routing-engineer: #652's rule works on this layout. Not like for like: there M carried 1 to 2% of the flow before the attack, here none (perfect wires).

**Fields to 240 s, measured** (`sim/scenarios/failing_fields.py`, `delivery_rank_shadow.py`'s fields and seven arms, seeds 0-7 on `--mac-offset 0`, 671a0ef1, both timings, tracking off vs on). With four captured relays that drop data the rule delivers 4 to 9 points more, from 25 s to 239 s, and 3 to 4 with one. The droppers that wait 16 frames and then drop 3 or 4 of 8 by number cost the mesh 19 to 27 points with four captured, and the rule wins back 2 to 7, late as much as early, under `timing="arrival"` too: the rule's effect does not fade by 239 s. That is a mean over flows and seeds, not a claim about each flow: with the rule on about half of all packets still cross a captured radio (that share does not rise late), and 9 to 11 flows of 62 send nearly all of their last 60 s through one (principal's count on #681, any hop, not the source's next hop); whether those flows went back or had no other way is unmeasured. Its costs: -1.7 [-3.4, -0.2] points early with four relays that wait and then drop 25% (tick), -1.3 [-2.1, -0.6] early with four that drop only reports (arrival), -0.9 [-1.6, -0.3] late with one waiting 25% dropper (arrival), -0.8 to -0.9 late on the honest fields (tick), and up to 0.08 more radio sends per packet; loops stay under 0.25% everywhere, counted from `Flow.hops`. These arms wait 16 frames, not the 40 asked for above; `chosen_flow.py` has the 40-frame waiter on §5's layout. Still to do: the figures in `delivery_rank_shadow.py` and `delivery_reports.py`.

**`delivery_reports.py`, measured** (#693, 2257e3db): `record_alarms` now reads `driver.alarms()`. Junk and replay arms on `--mac-offset` 0, 1000, 5000, 9000 (40 runs each), honest fields on 0 and 1000; figures in its docstring. Every second alarm (on n13 or n22) is on a hop whose own route ran through the captured relay in the 10 s before it. Still to do: `delivery_rank_shadow.py` (#689).

**Shadow sweep on the router that applies the rule** (`delivery_rank_shadow.py`, seeds 0-19, 3936f50a, `EARLY` on `--mac-offset` 0 and 1000, `--late` on 0; the table is in its docstring). `failing` would still move 2% of packets or less early and under 6% late, worth under 0.8 points in any cell; that is a consistency check, since the shadow reads the router's alarms, and most of the loss stays (best hop 0.853 against 0.742 delivered with one data dropper, 0.590 against 0.434 with four). Gain against gain, the rule realises +4.0 and +7.4 points (#652's pair above) against the shadow's +6.3 and +9.5 forecast, inside the forecast's 95% intervals at their low end; cause not traced. Plain `ratio` on top of the rule still costs 1.2 to 1.5 points on honest fields and up to 2.9 with four data droppers. Report droppers cost nothing measurable under tick timing, the only timing this sweep runs; see the arrival-timing -1.3 above.

## Summary of Changes

The last item, the figures in `delivery_reports.py`, is re-measured on a fresh build at 44ae4256 (wf-g0bp, same PR); `delivery_rank_shadow.py` was re-measured at 3936f50a (above). Every arm this bean asked for is measured in `sim/scenarios/shared_relay.py`, `chosen_flow.py`, `failing_fields.py`, `delivery_rank_shadow.py` and `delivery_reports.py`, with the results above. wf-an5z closes on these numbers; that is the routing-engineer's call.
