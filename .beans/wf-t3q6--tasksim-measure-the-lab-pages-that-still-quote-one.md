---
# wf-t3q6
title: 'task(sim): measure the lab pages that still quote one run over several seeds'
status: completed
type: task
priority: normal
tags:
    - agent::ml
created_at: 2026-12-30T01:53:35Z
updated_at: 2027-01-01T18:04:15Z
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
- failover.py: done on agent/ml/failover-seeds. The default setting's sweep
  runs now reboot their relay, so the rejoin headline is a median over seeds
  0-9 (0.45 s, 0.05 to 0.60 s) and the summary's reroute time is the sweep's
  median (2.2 s), not seed 37's 0.35 s and 1.8 s. Seeds 10-19 and 20-29 give a
  0.40 s rejoin and a 1.95 s and 1.75 s reroute. The drawing and the first two
  charts stay seed 37's, to match the sandbox preset. battery_life.py remains.
- battery_life.py: done on agent/ml/battery-life-seeds. Every point runs on 10 seeds (each its own sensor sites and OGM schedule) and the page draws each point's median run. Over seeds 0-19 the headlines did not move at the precision quoted: a typical sensor lasts 21.4 to 21.5 days and spends 95% of its energy listening; the sleeping leaf's 10 years does not depend on the seed. The sweep points move by up to half a day (10 sensors: 20.7 to 21.2 days over seeds 0-9).

## Summary of Changes

All four pages now quote a median over several seeds with its range: captured_device.py (#716), jammer_map.py (#724), failover.py (#731) and battery_life.py (this branch: `run_study` in `sim/scenarios/battery_life.py` sweeps the seeds and `showcase` quotes the range; `justfile:403`, `just sim-export`, runs it with its default 10 seeds). The published `www/sim/data/*.json` pick these up at the next `just sim-export`.
