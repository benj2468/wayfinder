---
# wf-hsdr
title: 'fix(ci): ci-ok passes when the image job fails'
status: completed
type: bug
priority: high
tags:
    - area::infra
created_at: 2026-12-24T19:20:51Z
updated_at: 2026-12-24T20:06:35Z
---

Seen on PR 556 at 573ff10e, where the base image `rust:1.101-slim` was not published yet. Also found by reading `.github/workflows/ci.yml` at dabd549e.

`ci-ok` is the required check. It fails if any job in its `needs` list failed or was cancelled, and lets a skipped one pass, because docs-only PRs skip most jobs. `image` is not in that list. If it fails, every job that needs it (`build`, `build-embedded`, `build-stack-budget`, `build-web`, `test-rust`, `test-alloc-gate`, `test-python`) is skipped, and `ci-ok` is green although no Rust or Python test ran.

**Fix.** Add `image` to `ci-ok`'s `needs`, and a test in `scripts/tests/test_ci_workflow.py` that every job another `ci-ok` dependency needs is itself in the list. `.github/` is Ben's, so this waits for his go-ahead.

## Summary of Changes

`ci-ok` in `.github/workflows/ci.yml` now needs `image`. `test_the_required_check_sees_every_job_its_jobs_wait_for` in `scripts/tests/test_ci_workflow.py` fails if a job is left out this way again. Ben approved the workflow edit on 2026-12-24.
