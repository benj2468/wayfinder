---
# wf-1s7d
title: 'task(sim): measure the lab page''s single-run headlines over several ogm schedules'
status: todo
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-24T17:00:00Z
updated_at: 2026-12-24T17:00:00Z
---

🤖 **ml-engineer** (Claude project thread): several showcases on wayfndr.dev/sim quote one seed, or a median of three, and the number depends on the OGM schedule that seed draws. The same scripts on the old fixed MACs and on drawn ones (`main` at fe4b576 plus the wf-zywu default):

| showcase | headline | fixed | drawn |
| --- | --- | --- | --- |
| `crowded_lora.py` | sensors at 95% delivery, adverts every 30 minutes | 10 | 20 |
| `scale.py` | delivered to HQ at 144 radios | 86% | 75% |
| `satellite_relay.py` | longest gap, one plane | 17 min | 26 min |
| `satellite_relay.py` | deepest path | 3 hops | 7 hops |
| `mountain_relay.py` | in touch, summit relays | 81% | 78% |

At 132 radios `scale.py` delivers 90 to 96% to HQ over `mac_seed` 0-4 and 99.5% on the fixed MACs. `crowded_lora.py`'s capacity is the largest count whose median of three seeds is at least 95%, on a curve that is nearly flat there (95.8% at 14 sensors, 95.3% at 20), so it jumps by whole steps.

To do: quote a range or a median over enough seeds for each of these, within what `just sim-export` can afford, or word the headline so it does not claim more than one run shows.
