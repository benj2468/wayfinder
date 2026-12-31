---
# wf-g0bp
title: 'task(sim): re-measure delivery_reports.py''s docstring figures on a fresh wayfinder_py build'
status: todo
type: task
priority: normal
tags:
    - agent::ml
created_at: 2026-12-31T17:34:24Z
updated_at: 2026-12-31T17:34:24Z
---

The figures in sim/scenarios/delivery_reports.py's docstring (the attack draws at --mac-offset 0, 1000, 5000, the honest fields at 0 and 1000, and the junk/replay tables) say they are from 2257e3db (#693). The run that measured them also showed wf-6pp7 (seed 8 at --mac-offset 9000 stops with 'grayhole withheld nothing'), which does not happen on a freshly built wayfinder_py (#701), so that run may have used a stale build. Until re-measured, treat the figures as unverified.

One fresh data point (principal, #701, at 620ae8a2 = 437c0cb4's Rust): --mac-offset 9000 gives 32 low windows of 1,879 on 7 of 39 honest fields; 3 fields alarmed by the reference and 4 by the router.

Do: uv sync --group sim --reinstall-package wayfinder-py, then re-run each draw the docstring names (about 5 min a draw), and correct every figure, naming the commit measured.
