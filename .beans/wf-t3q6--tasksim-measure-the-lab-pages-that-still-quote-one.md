---
# wf-t3q6
title: 'task(sim): measure the lab pages that still quote one run over several seeds'
status: todo
type: task
priority: normal
tags:
    - agent::ml
created_at: 2026-12-30T01:53:35Z
updated_at: 2026-12-31T13:53:58Z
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

## Progress

- captured_device.py: done on agent/ml/captured-device-seeds. The HQ-only sweep now carries the joiners, and the outsider-packet and new-member headlines and the summary come from it (0 of 84,000 outsider packets and a 0.40 s join, 0.30 to 0.50 s, over seeds 0-9 on four draws). failover.py, battery_life.py and jammer_map.py remain.
- jammer_map.py: done on agent/ml/jammer-map-seeds. Both maps run on 5 seeds; the page draws the median seed's maps and quotes each headline's range. The strong jammer halves traffic from 47-49 of 154 positions (seeds 0-9) and 46-48 (10-15); the weak jammer's one position and the 875 m reach did not move. failover.py and battery_life.py remain.
