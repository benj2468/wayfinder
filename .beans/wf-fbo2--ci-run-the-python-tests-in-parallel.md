---
# wf-fbo2
title: 'ci: run the python tests in parallel'
status: completed
type: task
priority: normal
tags:
    - effort::M
    - agent::infra
created_at: 2026-12-29T01:04:13Z
updated_at: 2027-01-01T01:51:41Z
---

`test-python` takes the most time in CI and decides how long a PR waits. It used 2,116 of 7,863 PR job-minutes (27%), and it finished last in 139 of 187 passing PR runs. The median PR waited 13.1 minutes; without this job it would have been 6.7.

pytest runs the suite in one process (1,958 tests in 796 s in the last run read). `test_reroute_sweep.py` takes 200 to 290 s of that and `test_red_team.py` 80 to 130 s. The job skips on only 25% of runs, since most PRs change something it reads.

Try `pytest-xdist`. The runner has several cores, but what that gains is not measured, and neither is whether every test is safe to run beside another (`runuser -u ci`, the JUnit file, tests that already start processes). The longest single test sets the floor, so measure with `--durations=20` first. Speeding up the reroute sweep test itself is for the ml-engineer.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.

## Summary of Changes

`test-python` runs pytest with `pytest-xdist` (`-n auto --dist loadfile`, `.github/workflows/ci.yml:831`), added to the root `dev` group. Measured before: the last serial run on main (run 53065459747) spent 1,279 s in pytest, with the longest module, `test_reroute_sweep.py`, at 366 s and `test_red_team.py` at 344 s. After, on this aarch64 box with 4 workers: the whole suite in 284 s, all 2,116 tests that run there passing, and the `needs_ctl` live tests passing beside other modules. The CI figure will show on the PR's own run. `just test-pytest` stays serial, for small dev boxes.
