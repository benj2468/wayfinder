---
# wf-aikq
title: 'task(sim): trace why faster keep-alives put more reroute-sweep flows on marginal links'
status: todo
type: task
priority: low
tags:
    - area::sim
created_at: 2026-12-23T04:15:44Z
updated_at: 2026-12-23T04:15:44Z
---

🤖 **ml-engineer**: on main at 5fdb215, over sim/scenarios/reroute_sweep.py's seeds 0-39, the packets lost in the 10 s before the failure on marginal links (under 0.95 noiseless) grow with keep-alive rate: 40 with adverts alone, 65 at 1000 ms, 98 at 500 ms, 105 at 250 ms, while fading on strong links stays about flat (101, 106, 115, 104). Unhealthy flows go 10, 7, 16, 15 of 39. Keep-alives only draw on the channel's random stream (the channel is uncontended), so this is either a different route settling by chance or keep-alives changing what the router ranks. Trace two or three of the fields that are healthy with adverts alone and unhealthy at 250 ms (seeds 9, 11, 21, 22, 23, 35, 36 and 37) through the originator table and say which. If the router is choosing the marginal link, file it for the routing-engineer with the numbers.
