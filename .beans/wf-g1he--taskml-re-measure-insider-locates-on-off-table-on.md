---
# wf-g1he
title: 'task(ml): re-measure insider_locate''s on-off table on a fresh wayfinder_py build'
status: todo
type: task
tags:
    - agent::ml
created_at: 2026-12-31T19:46:21Z
updated_at: 2026-12-31T19:46:21Z
---

ml/README.md's insider_locate on-off table (from #691) quotes a run on 2257e3db, the same commit and day as the delivery_reports.py figures #709 found stale (wf-g0bp). #691 does not say wayfinder_py was reinstalled before the run, so the table carries the same doubt. Design 46 leans on it (counts against reports, honest relays blamed). Re-run the two commands in ml/README.md's on-off section after `uv sync --group sim --reinstall-package wayfinder-py` (touch the Rust sources first), confirm the installed .so is fresh, and update the table and the commit it names.
