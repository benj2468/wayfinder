---
# wf-4s5x
title: 'fix(routing): a mesh just past the originator table loses 4 to 10% of its traffic to one node'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-24T17:08:43Z
updated_at: 2026-12-24T17:08:43Z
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
