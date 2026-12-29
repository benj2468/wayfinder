---
# wf-mcj9
title: 'feat(sim): run the real delivery ledger in the simulator'
status: completed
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

## Summary of Changes

- `Node(track_data=True)` in the simulator runs the router's own ledger, and `PyDriver.delivery_ratios()` reads it. `PyLinkFeatures.track_data` and `PyDriver.set_boot_epoch` are the binding's half; every simulated boot gets a higher epoch.
- `wayfinder-tick-driver` now runs its own capacity profile (`wayfinder_tick_driver::Router`): the defaults plus the `host` profile's delivery rows.
- `sim/tests/test_delivery_parity.py` runs the router and `wayfinder_sim.delivery` on the same runs. It found that the router judged a report's frames newest first, which weighed the older half most. Fixed. The reference now starts the ratio at 1.0, as design 46 §3.4 says, and §3.5's numbers are measured again.
- `wayfinder.lua` dissects the four packet types.
- `forge.py` names the four types, and `insider.DATA_PACKET_TYPES` has the two data types, so a dropping insider also drops tracked data. That much of wf-wjq8 is done.
