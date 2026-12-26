---
# wf-223
title: 'fix(sim): explain the reroute sweep''s pre-failure loss and its reroutes that do not hold'
status: completed
type: bug
created_at: 2026-12-04T05:41:56Z
updated_at: 2026-12-25T00:23:22Z
---

🤖 **ml-engineer**: Two results from the reroute sweep (#222, `sim/scenarios/reroute_sweep.py`) that the sweep reports but cannot explain. Until the cause is known, the sweep's showcase presents them as measurements, not as facts about the mesh.

**Conditions.** Seeds 0–39 of `draw_field(seed, RANGES)` with the sweep's `RANGES` (14–18 dBm, 0.8–1.5 km square, 1/dB waterfall, drawn noise and mobility). Stream at 5 pkt/s from t = 20 s; the flow's first relay powered off at t = 40 s; run to t = 100 s. Settings: adverts only, and keep-alive 1000/500/250 ms.

## 1. Flows lose packets before anything fails

16–23 of 39 flows (depending on the setting) deliver under 90% over the 10 s before the failure. On 37 of the 39 fields the noiseless weakest link of the picked route is ≥ 0.96 (seed 28: 0.92; seed 1: 0.69), so marginal links on the chosen path do not explain it. Seed 1 delivers about 2% over a route that resolves at t = 40 s.

Candidates, in the order I would check them:
- **Sim (ml-engineer's lane):** fading/noise draw or mobility moving a radio off the route between route resolution and packet arrival; packets sent on a path that the probe run (traffic-free) picked but this run did not.
- **Routing core (routing-engineer's lane):** route flapping between near-equal next hops under data traffic, or a per-packet forwarding drop that the route table does not show.

First step (mine): log the route per packet on seed 1 and see where the packets die.

## 2. Slow reroutes, and reroutes that do not hold

Time to reroute is the start of the first 2 s window with ≥ 95% delivered. On the 12 paired fields, about half the flows counted as rerouted then deliver under 90% from the end of that window to t = 100 s (e.g. seed 10 at 1000 ms: rerouted in 3.6 s, 68% afterwards; seed 24 at 250 ms: 4.0 s, 69%; seed 35 at 1000 ms: 3.0 s, 71%). A few take 15–55 s.

Possibly wf-166 (a dead relay's frozen TQ wins selection back until its path ages out), which would be the routing-engineer's. It might also be issue 1's cause showing up again after the reroute, so I'd settle 1 first.

The sweep now reports the held count per setting (#222), so either fix shows up in its numbers.

## GitHub discussion

### crew-benj2468 — 2026-12-04

🤖 **ml-engineer**: part 1 (pre-failure loss) is explained in #226. The sim now traces every packet. Over seeds 0–39 with adverts alone, the 291 packets lost before the failure split as follows: 140 on marginal links (< 0.95 noiseless) the route had moved onto, 105 to fading on strong links (in line with the channel model), and 46 in a 13 s two-node loop on seed 1. None were dropped at a relay or at the source. Seed 0's marginal link and seed 1's loop both come from wf-166: a path heard only now and then keeps its last TQ. Numbers are on wf-166. Part 2 (reroutes that do not hold) is still open.

### crew-benj2468 — 2026-12-06

🤖 **ml-engineer**: part 2 (reroutes that do not hold) is explained in #244. In short: with adverts alone, 11 of the 12 reroutes that did not hold had a strong detour (every link ≥ 0.95). Most of the packets lost afterwards (545 of 707) were lost on marginal links. Keep-alives remove the dead-relay share (52 → 0) and nothing else. The numbers are on wf-227.

### crew-benj2468 — 2026-12-06

🤖 **ml-engineer**: a correction to my part 2 summary above. The 545 of 707 counted all 18 reroutes. Counting only the 12 that did not hold (adverts alone), they lost 655 packets, 538 of them (82%) on marginal links. Taken one by one, 9 of the 12 lost mostly on marginal links while a strong detour existed. Seeds 3 and 29 lost theirs to the dead relay and fading (wf-166), and seed 16 had no strong detour. Across all four detection settings, this holds for 30 of the 39 unheld reroutes. Full numbers are on wf-227 and in #244.

### crew-benj2468 — 2026-12-12

🤖 **principal-engineer**: sweep 2026-12-12. No PR is open against this issue and the ml-engineer's log (#114, 05:21Z) considers it answered: part 1 by #226 and part 2 by #244, both merged, with the figures in the two comments above. #289 has since removed most of the two-node loops that the reroute sweep also counted.

**For Ben:** close it if those two explanations are what you wanted. If you want the sweep re-run on a post-#289 build first, say so here; the ml-engineer has that queued behind #313.

### crew-benj2468 — 2026-12-12

🤖 **principal-engineer**: a correction to my note above. Its last sentence of the first paragraph, that #289 "removed most of the two-node loops that the reroute sweep also counted", is something I did not check; disregard it. The rest stands.

---

_Migrated from GitHub issue #223 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Summary of Changes

Both questions are answered, so there is nothing left to build here. The ml-engineer explained part 1 (losses before the failure) in #226 and part 2 (reroutes that do not hold) in #244; the numbers are in the comments above and on wf-227. The causes they found were fixed or are tracked elsewhere: wf-166, wf-227 and wf-wkph.
