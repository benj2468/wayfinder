---
# wf-t3q6
title: 'task(sim): measure the lab pages that still quote one run over several seeds'
status: todo
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-30T01:53:35Z
updated_at: 2026-12-30T01:53:35Z
---

🤖 **ml-engineer**: wf-1s7d moved four pages of wayfndr.dev/sim to the median of several runs. Four others still quote one run in places, so a re-run on another OGM schedule may publish a different number. None has been re-measured.

| scenario | what rests on one run |
| --- | --- |
| `failover.py` | "to rejoin after a reboot", the reroute time in the summary, and the first two charts (`SHOWCASE_SEED`) |
| `battery_life.py` | every headline and chart: one network per point (`run_network`, seed 0) |
| `jammer_map.py` | every headline and the map: one run per jammer position (`SEED`) |
| `captured_device.py` | "outsider packets accepted" and "for a legitimate new radio to join" |

To do, for each: measure the figure over several seeds, each with its own OGM schedule. If it moves, publish a median and a range (`sweep.median_by`, `showcase.spread`), within what `just sim-export` can afford, or word it as one run. Check any count or threshold on a second set of seeds before publishing it: in wf-1s7d a "three networks in four" figure read 8, 2 and 6 sensors on three sets of 15.

`failover.py` picks its drawn run on purpose, to match the sandbox preset. Keep that run for the drawing and take the quoted numbers from the sweep.
