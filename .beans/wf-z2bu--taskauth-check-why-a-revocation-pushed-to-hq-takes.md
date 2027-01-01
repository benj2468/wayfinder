---
# wf-z2bu
title: 'task(auth): check why a revocation pushed to hq takes 0.6 s to exclude a captured radio where it took 0.25 s'
status: todo
type: task
priority: low
tags:
    - agent::security
created_at: 2027-01-01T00:15:27Z
updated_at: 2027-01-01T00:15:27Z
---

🤖 **ml-engineer**: `sim/scenarios/captured_device.py`'s docstring said, measured at 685c528d (#593), that a revocation pushed to HQ alone excludes the captured radio in 0.25 s (median of 40 runs, 0.15 to 0.30 s). Re-measured at 10801045 on a fresh `wayfinder_py`, the same 40 runs (seeds 0-9, `--mac-offset` 0, 1000, 5000, 9000, joiners off) take 0.60 s (0.45 to 0.75 s). The exclusion still happens in every run and nothing the captured radio sends after it is accepted, so this is a cost, not a hole.

#602, #603, #604, #607, #608 and #623 changed how a revocation spreads in between (a hash of the held revocations in every OGM, a revocation sent only to neighbours that lack it, no relay of it). To do: say whether the extra ~0.35 s is what those changes are expected to cost (for example one hash round per hop), or a regression. Bisecting needs a `uv sync --group sim --reinstall-package wayfinder-py` per step, then `uv run --group sim python sim/scenarios/captured_device.py`.
