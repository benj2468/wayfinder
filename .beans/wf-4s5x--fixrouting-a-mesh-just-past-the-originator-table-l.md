---
# wf-4s5x
title: 'fix(routing): a mesh just past the originator table loses 4 to 10% of its traffic to one node'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-24T17:08:43Z
updated_at: 2026-12-24T19:44:07Z
---

🤖 **ml-engineer**: found while drawing each run's OGM schedule from its seed (wf-zywu).

`sim/scenarios/scale.py` at 132 radios, each streaming to HQ in the corner. Every router uses the default profile, which holds 128 others, so three of the 131 do not fit. 60 s warm-up, 60 s measured, seed 0; only the OGM schedule differs between rows:

| schedule | delivered to HQ | delivered from HQ | frames/s per radio |
| --- | --- | --- | --- |
| `mac_seed=0` | 94.9% | 93.3% | 25.7 |
| `mac_seed=1` | 96.2% | 92.6% | 25.5 |
| `mac_seed=2` | 95.0% | 92.6% | 25.6 |
| `mac_seed=3` | 89.9% | 93.2% | 25.6 |
| `mac_seed=4` | 94.7% | 93.1% | 25.7 |
| `FIXED_MACS` | 99.5% | 92.7% | 25.4 |

The fixed MACs, the only schedule measured until now, were the lucky case. HQ's own table and the median table are full (128) in every row, and control traffic does not storm (wf-104 holds).

**Question:** is the loss to HQ the eviction order's? A full table evicts the least-recently-heard originator, whether or not traffic is flowing to it, so a relay may drop HQ, which every flow needs, to admit a radio nothing sends to. That is a hypothesis: nobody has yet counted how often a relay on a path to HQ lacks a route to HQ, or what the packets were dropped for. Measure that first.

If it holds, a rule that prefers to keep originators with recent traffic would be a change to the engine's eviction policy. A mesh meant to run past 128 others can use the `host` profile (4,096) today.

`sim/tests/test_scale.py` bounds delivery to HQ at 0.85 here because of this; tighten it with the fix.

## Summary of Changes

The hypothesis held. On the worst schedule (`mac_seed=3`), 145 of the packets lost on the way to HQ in 20 s were dropped by a relay: 59 had no route to HQ, and the rest had one the relay did not use. With the fix no packet to HQ is dropped by a relay on any of the six schedules.

A full table now evicts, in this order (`libs/batman/src/engine.rs:1836`): an originator silent for more than three of its intervals, design 62's threshold, however busy; then the one that has gone longest without traffic (`OriginatorRecord::idle_rounds`); then the one heard longest ago. Use is noted for relayed packets in `relay_next_hop` (`libs/batman/src/engine.rs:260`) and for the node's own in `handle_local` (`libs/wayfinder/src/lib.rs:3730`) and `handle_local_mcast` (`libs/wayfinder/src/lib.rs:2934`). Ageing is untouched: nothing in it reads the count.

| nodes | to HQ before | to HQ after | from HQ before | from HQ after |
| --- | --- | --- | --- | --- |
| 132, six schedules | 89.9 to 99.5% | 99.2 to 99.7% | 92.6 to 93.3% | 96.7 to 97.2% |
| 169, one schedule, 15 s | 17.5% | 91.3% | 12.6% | 25.1% |

What is left from HQ is the table's size: HQ sends to 131 nodes and can hold 128. A node with more destinations in use than its table holds still loses the ones that do not fit, and now it is the same few rather than a changing set.
