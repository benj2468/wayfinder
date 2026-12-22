---
# wf-mcj9
title: 'feat(sim): run the real delivery ledger in the simulator'
status: todo
type: feature
tags:
    - area::sim
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T20:09:26Z
parent: wf-7m5g
blocked_by:
    - wf-hkix
---

PR E of design 46 §9.4: `wayfinder-tick-driver` passes the epoch through, `wayfinder-py` gets `delivery_ratios()`, `wayfinder-shark` dissects the four types. Then §7.1's parity test against `wayfinder_sim.delivery`.
