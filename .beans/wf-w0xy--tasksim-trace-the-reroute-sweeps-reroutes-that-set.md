---
# wf-w0xy
title: 'task(sim): trace the reroute sweep''s reroutes that settle on a marginal link'
status: todo
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T04:15:44Z
updated_at: 2026-12-23T04:15:44Z
---

🤖 **ml-engineer**: on main at 5fdb215 (designs 34 and 41 in), 28 of the 57 reroutes that did not hold across sim/scenarios/reroute_sweep.py's four settings (seeds 0-39) lost most of their packets on a marginal link (under 0.95 noiseless) while a detour with every link at 0.95 or better existed. Seeds 4 and 24 do so under every setting. Design 41 was expected to remove this (wf-227) and has not. Trace seed 4 with adverts alone through the originator table after the reroute: which path the source and each relay hold, its TQ and reception ratio against the strong detour's. If path selection is choosing the marginal link, that is a routing bug to file for the routing-engineer with these numbers.

## Progress

🤖 **ml-engineer**: the share holds on other schedules. On main at dca87e0, over four schedule draws (`--mac-offset` 0, 1000, 5000, 9000), 95 of 193 reroutes that did not hold lost most on a marginal link with a strong detour available. Which seeds do it depends on the draw, because the flow picked changes: seed 4 picks n1 to n7 and holds at the sweep's default, but picks n1 to n0 and delivers 57-62% afterwards under every setting at `--mac-offset 9000`. Trace that one.
