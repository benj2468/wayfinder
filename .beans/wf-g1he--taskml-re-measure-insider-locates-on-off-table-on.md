---
# wf-g1he
title: 'task(ml): re-measure insider_locate''s on-off table on a fresh wayfinder_py build'
status: completed
type: task
priority: normal
tags:
    - agent::ml
created_at: 2026-12-31T19:46:21Z
updated_at: 2026-12-31T22:00:14Z
---

ml/README.md's insider_locate on-off table (from #691) quotes a run on 2257e3db, the same commit and day as the delivery_reports.py figures #709 found stale (wf-g0bp). #691 does not say wayfinder_py was reinstalled before the run, so the table carries the same doubt. Design 46 leans on it (counts against reports, honest relays blamed). Re-run the two commands in ml/README.md's on-off section after `uv sync --group sim --reinstall-package wayfinder-py` (touch the Rust sources first), confirm the installed .so is fresh, and update the table and the commit it names.

## Summary of Changes

Re-ran both `--on-off` commands, and the same with `--min-withheld 0`, at 6e0c9223 after `uv sync --group sim --reinstall-package wayfinder-py` with the Rust sources touched (the `.so` was compiled in this worktree's `libs/wayfinder-py/target/release` during the run). Updated `ml/README.md`'s on-off tables, their bullets, and the steady table quoted as 4525a5c6, whose rows the steady runs reproduce. The largest change in one cell was 27 points (honest relays blamed under `counts`, false next hop, at 15 s on, default fields, selective: 35% → 8%; under `counts` at 5 s on, default fields, selective: 22% → 0%; under steady `counts`, default fields, selective: 27% → 12%), but every conclusion in the section still holds.
