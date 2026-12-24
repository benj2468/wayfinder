---
# wf-mg7p
title: 'feat(sim): manage a live simulated node over its management api'
status: completed
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T17:00:00Z
updated_at: 2026-12-22T17:00:00Z
---

A live simulated run carried real programs but could not be looked into: `wayfinderctl` and the dashboards had nothing to connect to. That was the main reason left to keep the docker mesh, which costs upkeep outside the simulator.

## Summary of Changes

`wayfinder_server::PolledServer` serves the ordinary TLS management listener for a router whose owner has no event loop, `wayfinder_py.PyManagementServer` wraps it, and `wayfinder_sim.live.ManagementPort` gives one to a node of a live run. `sim/scenarios/live_mesh.py --manage` serves every node.
