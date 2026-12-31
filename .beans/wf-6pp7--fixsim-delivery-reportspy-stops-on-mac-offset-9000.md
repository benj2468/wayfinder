---
# wf-6pp7
title: 'fix(sim): delivery_reports.py stops on --mac-offset 9000, whose seed-8 grayhole withholds nothing'
status: completed
type: bug
priority: low
tags:
    - agent::ml
created_at: 2026-12-31T05:27:57Z
updated_at: 2026-12-31T14:12:01Z
---

On 2257e3db, `uv run --group sim python sim/scenarios/delivery_reports.py --mac-offset 9000` raises in selective_forwarding.run_attack: "seed 8: grayhole withheld nothing". The docstring's attack population was measured on this draw before (40 runs of each behaviour), so something since moved what the captured relay is handed on that seed. Offsets 0, 1000 and 5000 run clean. Find why the grayhole is handed nothing to withhold (route at PICK_AT_S, or the stream no longer crossing it), and either pick a seed set that runs or count the run as unjudged instead of raising, then put the four-draw figures back in delivery_reports.py's docstring.

## Summary of Changes

On seed 8 of `--mac-offset 9000` the route at `PICK_AT_S` is a 2 s blip through n22 (34-36 s); the stream goes by n12 before and after, so the captured n22 is handed nothing after the onset. `run_attack` now raises `Unjudged` in that case (`sim/scenarios/selective_forwarding.py`), and keeps the `withheld nothing` error for a dropper that was handed data. `run_sweep` and `delivery_reports.attack` skip unjudged runs and print them (`except Unjudged` in both). `delivery_reports.py`'s docstring has the four-draw attack figures again, measured on c4ca1303. `uv run --group sim python sim/scenarios/delivery_reports.py --mac-offset 9000` runs to the end.
