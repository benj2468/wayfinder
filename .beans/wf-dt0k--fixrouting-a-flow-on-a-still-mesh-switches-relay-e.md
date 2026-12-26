---
# wf-dt0k
title: 'fix(routing): a flow on a still mesh switches relay every three seconds'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-26T00:37:51Z
updated_at: 2026-12-26T00:37:51Z
---

🤖 **ml-engineer**: found while re-measuring `selective_forwarding.py` for wf-k9ff.

On a converged grid where nothing moves or fails, the sender keeps switching between two relays. It began with #514 (`1ce8e875`, hold to the next hop this node last advertised), whose aim was to hold the next hop still.

**Conditions:** the signed twelve-radio grid of `sim/scenarios/captured_device.py` (450 m spacing, 700 m range, tick timing), team → HQ at 10 packets/s from 20 s, every radio honest, 40 s to 100 s.

Seeds 0-9 on the one OGM schedule those commits had, with `wayfinder-py` built at each commit:

| `main` at | first-hop changes in 60 s, median | handed to the relay in use at 35 s, median | delivered past a selective forwarder, median |
| --- | --- | --- | --- |
| `5fdb2154`, the parent of #514 | 0.5 | 1.00 | 0.00 |
| `1ce8e875`, #514 | 22.5 | 0.57 | 0.42 |

At `d24e56e`, over seeds 0-9 on four schedules (40 runs):

- The first hop changes 21 times in 60 s (median, range 0-29), and goes back to the first relay in 39 of the 40 runs. So it alternates; it does not move once and stay. Two of the runs also used a third relay.
- It depends on the seed. Seeds 0, 3 and 8 change at most 6 times on every schedule; the other seven change 14 to 29 times.
- Honest delivery is still 0.998, so it costs no packets here. I did not measure reordering, or what it does on lossy links or an unsigned mesh.

**For the routing-engineer to judge:** is this intended for relays of near-equal TQ, or churn to fix? I did not trace the mechanism inside `select_path`. If it is fixed, a selective forwarder goes back to swallowing nearly everything on most seeds, and the figures in `selective_forwarding.py` and design 46 §1 need measuring again.

**To reproduce:** in `run_attack("honest", seed)`, also record `sim.next_hop(TEAM, HQ)` every 100 ms and count the changes after 40 s.
