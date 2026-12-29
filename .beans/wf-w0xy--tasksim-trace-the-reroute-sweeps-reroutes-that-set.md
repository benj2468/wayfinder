---
# wf-w0xy
title: 'task(sim): trace the reroute sweep''s reroutes that settle on a marginal link'
status: completed
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T04:15:44Z
updated_at: 2026-12-28T15:34:17Z
---

🤖 **ml-engineer**: on main at 5fdb215 (designs 34 and 41 in), 28 of the 57 reroutes that did not hold across sim/scenarios/reroute_sweep.py's four settings (seeds 0-39) lost most of their packets on a marginal link (under 0.95 noiseless) while a detour with every link at 0.95 or better existed. Seeds 4 and 24 do so under every setting. Design 41 was expected to remove this (wf-227) and has not. Trace seed 4 with adverts alone through the originator table after the reroute: which path the source and each relay hold, its TQ and reception ratio against the strong detour's. If path selection is choosing the marginal link, that is a routing bug to file for the routing-engineer with these numbers.

## Progress

🤖 **ml-engineer**: the share holds on other schedules. On main at dca87e0, over four schedule draws (`--mac-offset` 0, 1000, 5000, 9000), 95 of 193 reroutes that did not hold lost most on a marginal link with a strong detour available. Which seeds do it depends on the draw, because the flow picked changes: seed 4 picks n1 to n7 and holds at the sweep's default, but picks n1 to n0 and delivers 57-62% afterwards under every setting at `--mac-offset 9000`. Trace that one.

## Summary of Changes

Traced, and **path selection is not what loses these packets**. Most of these reroutes could not have held whatever route was chosen. The sweep's test for "a strong detour existed" was wrong, and it now asks a better question.

**The yardstick.** `best_detour` took the weakest *noiseless* link of the widest path and called 0.95 strong. That leaves out the channel's per-frame noise, which takes such a link down to as little as 0.8, and the loss each extra hop adds. `attainable_delivery` in `sim/scenarios/reroute_sweep.py` replaces it: what the best route around the dead relay would deliver over the same window, noise included. `run_failure` calls it for every reroute, and the printed table and the showcase text use it.

**Is the new one right?** The sweep now prices the routes the flows really used the same way (`Failure.used`) and prints them beside the packets counted. Over all four settings they come to 81.2% on the 147 reroutes that did not hold, where 80.8% was delivered, and to 95.4% on the 286 that held, where 95.7% was.

**Result** (seeds 0-39, `--mac-offset` 0, 1000, 5000 and 9000, `main` at 91a4a946):

| detection | did not hold | no route delivers 90% | delivered | best route |
|---|---|---|---|---|
| adverts only | 30 | 13 | 81.9% | 88.9% |
| + keep-alive 1000 ms | 46 | 32 | 80.2% | 85.7% |
| + keep-alive 500 ms | 38 | 23 | 80.8% | 87.2% |
| + keep-alive 250 ms | 33 | 18 | 80.6% | 86.6% |
| all | 147 | 86 (59% [37%, 78%]) | | +6 points [5, 7] |

Of the 46 that the old test blamed on a marginal link with a strong detour available, 28 had no route at 90%. Seed 4 at offset 9000, the one named above, is one of them: its best route delivers 89%.

**What the router does lose**, with adverts alone, from the source's originator table read every 0.5 s (a one-off script, not committed):

- With perfect knowledge of the links and its own hop penalty, the router would have delivered 87.1% on the 30 that did not hold, against 82.3%. On the 73 that held, 96.8% against 95.1%. The penalty itself costs 1 to 2 points against the best route, which is often 4 to 5 hops.
- When the source held a path worth at least 5 points more than the one it used, that path's TQ was no higher in 764 of 822 samples. So selection follows its table, and the TQ is what is off.
- Those spells last 2 s at the median (131 of them), and 7% of the time in them is in spells over 20 s. That fits a noisy estimate, not a route stuck on a bad link. What makes the estimate noisy was not traced: wf-tq5p is filed for it, with these numbers.

**Older conclusions that used "a strong detour existed":** the comments on wf-227 and wf-223 (30 of 39 unheld reroutes) and wf-r3sw's docstring figures. They were measured on older routers and not re-run. Design 41, which fixed wf-227, counts packets lost on marginal links and delivery, not detours, so it stands.
