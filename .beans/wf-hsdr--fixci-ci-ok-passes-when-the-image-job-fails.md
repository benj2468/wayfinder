---
# wf-hsdr
title: 'fix(ci): ci-ok passes when the image job fails'
status: todo
type: bug
priority: normal
tags:
    - area::infra
created_at: 2026-12-24T19:20:51Z
updated_at: 2026-12-24T19:20:51Z
---

Found by reading `.github/workflows/ci.yml` at dabd549e; also noted by the principal-engineer.

`ci-ok` is the required check. It fails if any job in its `needs` list failed or was cancelled, and lets a skipped one pass, because docs-only PRs skip most jobs. `image` is not in that list. If it fails, every job that needs it (`build`, `build-embedded`, `build-stack-budget`, `build-web`, `test-rust`, `test-alloc-gate`, `test-python`) is skipped, and `ci-ok` is green although no Rust or Python test ran.

**Fix.** Add `image` to `ci-ok`'s `needs`, and a test in `scripts/tests/test_ci_workflow.py` that every job another `ci-ok` dependency needs is itself in the list. `.github/` is Ben's, so this waits for his go-ahead.
