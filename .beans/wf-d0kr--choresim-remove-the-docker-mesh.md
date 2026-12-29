---
# wf-d0kr
title: 'chore(sim): remove the docker mesh'
status: completed
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T17:30:00Z
updated_at: 2026-12-22T17:30:00Z
---

The docker mesh ran real `wayfinder-tap` nodes over docker networks. The simulator now carries real programs (wf-l1ve) and answers the management API (wf-mg7p), over modelled radios, so the docker mesh no longer earned its upkeep.

## Summary of Changes

Removed `scripts/topology.py` and its tests, `containers/sim.Dockerfile`, `containers/sim-builder.Dockerfile`, the `sim-up`, `sim-down` and `sim-binaries` recipes, and the documentation for them. The deployment compose files are untouched.
