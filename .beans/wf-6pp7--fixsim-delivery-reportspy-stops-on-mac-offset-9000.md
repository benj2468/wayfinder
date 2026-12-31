---
# wf-6pp7
title: 'fix(sim): delivery_reports.py stops on --mac-offset 9000, whose seed-8 grayhole withholds nothing'
status: todo
type: bug
priority: low
tags:
    - area::sim
created_at: 2026-12-31T05:27:57Z
updated_at: 2026-12-31T05:27:57Z
---

On 2257e3db, `uv run --group sim python sim/scenarios/delivery_reports.py --mac-offset 9000` raises in selective_forwarding.run_attack: "seed 8: grayhole withheld nothing". The docstring's attack population was measured on this draw before (40 runs of each behaviour), so something since moved what the captured relay is handed on that seed. Offsets 0, 1000 and 5000 run clean. Find why the grayhole is handed nothing to withhold (route at PICK_AT_S, or the stream no longer crossing it), and either pick a seed set that runs or count the run as unjudged instead of raising, then put the four-draw figures back in delivery_reports.py's docstring.
