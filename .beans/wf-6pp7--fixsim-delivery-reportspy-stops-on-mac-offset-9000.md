---
# wf-6pp7
title: 'fix(sim): delivery_reports.py stops on --mac-offset 9000, whose seed-8 grayhole withholds nothing'
status: scrapped
type: bug
priority: low
tags:
    - agent::ml
created_at: 2026-12-31T05:27:57Z
updated_at: 2026-12-31T14:12:01Z
---

On 2257e3db, `uv run --group sim python sim/scenarios/delivery_reports.py --mac-offset 9000` raises in selective_forwarding.run_attack: "seed 8: grayhole withheld nothing". The docstring's attack population was measured on this draw before (40 runs of each behaviour), so something since moved what the captured relay is handed on that seed. Offsets 0, 1000 and 5000 run clean. Find why the grayhole is handed nothing to withhold (route at PICK_AT_S, or the stream no longer crossing it), and either pick a seed set that runs or count the run as unjudged instead of raising, then put the four-draw figures back in delivery_reports.py's docstring.

## Reasons for Scrapping

It no longer happens. With `origin/main`'s `sim/` and Rust (built on af82ba89, whose `libs/`, `bins/` and `Cargo.lock` match 437c0cb4), after `uv sync --reinstall-package wayfinder-py`, `uv run --group sim python sim/scenarios/delivery_reports.py --mac-offset 9000` runs to its end (5 min) and does not raise. On seed 8 the captured relay is n12, not n22, and every dropper is judged: `attack((8,), mac_offset=9000)` gives grayhole alarmed after 7.8 s, selective forwarder 7.9 s, blackhole 3.5 s, no other first hop alarmed.

The fault was seen on a stale `wayfinder_py` (see #701, round 3 of its review); whether a routing change since 2257e3db fixed it or it existed only on that stale build was not bisected. The docstring's four-draw figures are left as `main` has them, and were not re-measured here.
