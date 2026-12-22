---
# wf-l1ve
title: 'feat(sim): run real programs over the simulated radios'
status: completed
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T04:15:00Z
updated_at: 2026-12-22T04:15:00Z
---

The Python simulator models the radios (airtime, collisions, terrain, movement, jammers) but could only carry its own numbered packets. The docker mesh runs real programs but shapes each sender on its own, with no shared air. Neither answers "how does my software behave on this mesh, in this terrain?".

## Summary of Changes

`wayfinder_sim.live` ties the simulated clock to the wall clock and gives each node a network namespace whose only way out is its simulated radio. `sim/scenarios/live_mesh.py` drives a scout over a ridge with real programs on board. A run reports whether the machine kept up with the wall clock.
