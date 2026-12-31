---
# wf-km4h
title: 'ci: check whether the sandbox build can be skipped before setting up its shell'
status: completed
type: task
priority: normal
tags:
    - effort::S
    - agent::infra
created_at: 2026-12-29T01:04:13Z
updated_at: 2026-12-31T19:49:01Z
---

`build-sandbox-wasm` skips its build when nothing changed, but it asks only after `nix develop` has fetched the devShell and its shell hook has compiled `wayfinder-py` (about 80 s) and installed the Python packages. In a sample of 60 runs, 26 skipped. Those took a median of 168 s, against 189 s for the runs that built. The job used 806 job-minutes, 7% of the total, nearly all of it on setup.

Run `ci-cached.sh` on the runner and put `nix develop` in the command it guards, as `build-xtensa` does; its skipped runs take about 20 s. That saves about 2.5 minutes on the 43% of runs that skip.

The runs that do build also compile `wayfinder-py`, which `just sandbox-wasm` may not need. A smaller shell for this job would save that as well; check what the recipe uses first.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.

## Summary of Changes

`build-sandbox-wasm` now runs `scripts/ci-cached.sh` on the runner and puts `nix develop` inside the command it guards (`.github/workflows/ci.yml:685`), as `build-xtensa` does. A skipped run no longer fetches the devShell or runs its hook. `test_a_skippable_step_asks_before_entering_the_dev_shell` in `scripts/tests/test_ci_workflow.py` holds every `ci-cached.sh` step to that order. The second idea, a smaller shell for the runs that build, is split out as its own low-priority bean.
