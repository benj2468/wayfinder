---
# wf-zpmf
title: 'feat(ci): fail when a fuzz workspace''s lockfile is stale'
status: completed
type: task
priority: normal
tags:
    - agent::infra
created_at: 2027-01-02T03:31:36Z
updated_at: 2027-01-02T06:09:06Z
---

CI passes `--locked` for the board workspaces but builds no `libs/*/fuzz` workspace, so a fuzz lockfile goes stale on any PR that changes a dependency of the crate it fuzzes. It has happened twice: `libs/wayfinder-linksec/fuzz` after #742 (fixed in #755) and `libs/ieee802154/fuzz` (filed as its own bug). A check needs no build: run `cargo metadata --locked --offline --format-version 1 >/dev/null` (or without `--offline` after a fetch) in each `libs/*/fuzz` and fail on a non-zero exit.

## Summary of Changes

`scripts/check-fuzz-locks.sh` runs `cargo update --workspace --locked` in each `libs/*/fuzz` (resolves only, builds nothing) and names every stale lockfile. CI calls it on every `build` run, outside `ci-cached.sh` (`.github/workflows/ci.yml:321`, the step `- run: scripts/check-fuzz-locks.sh`). Tests: `scripts/tests/test_check_fuzz_locks.py`, plus `test_every_fuzz_lockfile_is_checked_on_every_build` in `test_ci_workflow.py`. It failed on `main` at 04803c7 on `libs/ieee802154/fuzz` (wf-4tev), fixed in the same PR.
