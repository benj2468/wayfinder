---
# wf-g0bp
title: 'task(sim): re-measure delivery_reports.py''s docstring figures on a fresh wayfinder_py build'
status: completed
type: task
priority: normal
tags:
    - agent::ml
created_at: 2026-12-31T17:34:24Z
updated_at: 2026-12-31T19:29:48Z
---

The figures in sim/scenarios/delivery_reports.py's docstring (the attack draws at --mac-offset 0, 1000, 5000, the honest fields at 0 and 1000, and the junk/replay tables) say they are from 2257e3db (#693). The run that measured them also showed wf-6pp7 (seed 8 at --mac-offset 9000 stops with 'grayhole withheld nothing'), which does not happen on a freshly built wayfinder_py (#701), so that run may have used a stale build. Until re-measured, treat the figures as unverified.

One fresh data point (principal, #701, at 620ae8a2 = 437c0cb4's Rust): --mac-offset 9000 gives 32 low windows of 1,879 on 7 of 39 honest fields; 3 fields alarmed by the reference and 4 by the router.

Do: uv sync --group sim --reinstall-package wayfinder-py, then re-run each draw the docstring names (about 5 min a draw), and correct every figure, naming the commit measured.

## Summary of Changes

Re-measured on 44ae4256 after `uv sync --group sim --reinstall-package wayfinder-py` (installed `.so` checked fresh), all four draws (`--mac-offset` 0, 1000, 5000, 9000), every arm the docstring names. `sim/scenarios/delivery_reports.py`'s docstring now quotes these and names the commit. The qualitative claims hold: every selective forwarder and grayhole flagged, no other first hop alarmed by the reference, every extra router alarm explained by a crossing of the captured relay. The numbers moved: blackhole flagged on 19 of 30 (was 16), grayhole worst 16.4 s (was 26.1), honest low windows 57 and 34 on 0 and 1000 (was 36 and 38), second alarms on 8 of 40 runs per junk arm (was 13, 9, 9). The 9000 honest draw reproduces the principal's data point on #701 exactly (32 of 1,879, 7 fields, 3 and 4 alarmed), which is the check that this build is fresh.
