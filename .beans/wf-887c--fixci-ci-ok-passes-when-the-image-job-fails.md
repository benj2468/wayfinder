---
# wf-887c
title: 'fix(ci): ci-ok passes when the image job fails'
status: todo
type: bug
priority: high
tags:
    - area::ci
created_at: 2026-12-24T17:57:52Z
updated_at: 2026-12-24T17:57:52Z
---

**What:** `ci-ok`, the one check branch protection requires, does not list `image` in its `needs`. When `image` fails, every job that runs in it (`test-rust`, `build`, `build-embedded`, `build-stack-budget`, `build-web`, `test-python`, ...) is skipped, and `ci-ok` passes over skipped jobs. The PR shows green with no Rust compiled or tested.

**Seen:** PR 556 at 573ff10e, where `rust:1.101-slim` was not published yet.

**Fix:** add `image` to the `needs` of `ci-ok` in `.github/workflows/ci.yml`. A backlog-only run skips `image`, which still passes.
