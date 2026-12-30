---
# wf-1s7d
title: 'task(sim): measure the lab page''s single-run headlines over several ogm schedules'
status: completed
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-24T17:00:00Z
updated_at: 2026-12-30T01:00:00Z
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

## Summary of Changes

The four pages publish the median of several runs, and the headlines give the range. The export runs them in parallel (`run_over`). On `main` at 8e1fdd1, over drawn schedules:

| showcase | headline | now |
| --- | --- | --- |
| `crowded_lora.py`, 15 networks | sensors at 95% delivery, adverts every 30 minutes | 14 (10 of 15 networks deliver there) |
| `scale.py`, 5 runs | delivered at 144 radios, weaker direction (from HQ) | 88% (88-89%) |
| `satellite_relay.py`, 5 flights | longest gap, one plane | 26-44 min |
| `satellite_relay.py` | deepest path | replaced: 63% of routed time crosses between satellites |
| `mountain_relay.py`, 15 flights | in touch, summit relays | 77% (75-80%) |

- The LoRa figure is 14 on two more sets of 15 networks as well (seeds 15-29 and 30-44).
- The 7-hop satellite path was a transient: 0 to 4 of about 6,560 samples per flight, so "deepest path" is gone from the page.
- The satellite page said links only close inside a plane. That was wrong: the split shells cross between satellites for 44% and 35% of routed time. It now says only one plane of six forms a full ring.
- The mountain page says when the flights do not separate its best two placements: the mix beats the summits on 4 of 15.
- The lab's other pages that quote one run are `wf-t3q6`.
- `www/sim/data` is not regenerated here. It was already out of date on `main`, and the site deploy recomputes it.
