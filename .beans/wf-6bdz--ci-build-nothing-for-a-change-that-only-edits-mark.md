---
# wf-6bdz
title: 'ci: build nothing for a change that only edits markdown'
status: completed
type: task
priority: normal
tags:
    - effort::S
    - agent::infra
created_at: 2026-12-29T01:04:13Z
updated_at: 2026-12-31T18:16:01Z
---

A PR that edits only Markdown runs every build and test. 53 of 240 PR runs were such PRs (mostly design docs). They took 1,153 of the 7,863 job-minutes PRs used, and 1,076 of those (14% of all PR minutes) were in jobs that cannot see a Markdown file. Five pushes to `main` were Markdown only too, at 49 minutes each, 14 of them publishing images.

The `changes` job already does this for `.beans/`. Extend its pattern to `*.md`. Checked on 2026-12-28: no Rust file has an `include_str!` of a `.md`, no test or script outside `scripts/bean-tests.py` (which `lint-beans` runs) reads one, and `treefmt` formats none. Check that again when making the change. `scripts/tests/test_ci_workflow.py` should pin that a change to one `.md` and one other file still builds everything.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.

## Summary of Changes

The `changes` job in `.github/workflows/ci.yml` (its `code=$(awk …)` line) now treats a `.md` file outside `www/` like a bean: a run that changes only those skips every build and test, and `ci-ok` passes over them. `www/*.md` still counts as code, because `scripts/build-site.sh` renders `www/content.md` and `scripts/tests/test_render_site.py` reads it. Re-checked on 2026-12-31: no `include_str!` of a `.md`, treefmt formats none (`nix fmt` emits 0 files for one), and no test outside `www/` and `.beans/` reads one. `scripts/tests/test_ci_workflow.py` runs the job's line against path lists, including a `.md` with a `.rs`, which still builds everything.
