---
# wf-6bdz
title: 'ci: build nothing for a change that only edits markdown'
status: todo
type: task
priority: normal
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-29T01:04:13Z
updated_at: 2026-12-29T01:04:13Z
---

A PR that edits only Markdown runs every build and test. 53 of 240 PR runs were such PRs (mostly design docs). They took 1,153 of the 7,863 job-minutes PRs used, and 1,076 of those (14% of all PR minutes) were in jobs that cannot see a Markdown file. Five pushes to `main` were Markdown only too, at 49 minutes each, 14 of them publishing images.

The `changes` job already does this for `.beans/`. Extend its pattern to `*.md`. Checked on 2026-12-28: no Rust file has an `include_str!` of a `.md`, no test or script outside `scripts/bean-tests.py` (which `lint-beans` runs) reads one, and `treefmt` formats none. Check that again when making the change. `scripts/tests/test_ci_workflow.py` should pin that a change to one `.md` and one other file still builds everything.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.
