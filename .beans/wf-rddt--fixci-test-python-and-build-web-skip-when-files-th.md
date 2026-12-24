---
# wf-rddt
title: 'fix(ci): test-python and build-web skip when files their tests read have changed'
status: completed
type: bug
priority: normal
tags:
    - area::infra
    - type::test-ci
    - effort::S
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:23:26Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `test_a_skippable_step_hashes_what_its_tests_read` in `scripts/tests/test_ci_workflow.py`.

**Where.** `.github/workflows/ci.yml:802` and `:633`, the inputs given to `scripts/ci-cached.sh`.

Not hashed, but read by the tests:
- `www/sim/sandbox/presets` and `www/sim/data` (`sim/tests/test_sandbox_presets.py`)
- `libs/wayfinder-sandbox/tests/parity` (`sim/tests/test_sandbox_parity.py`)
- `assets/logo` (`include_str!` in `bins/wayfinder-web/src/components/logo.rs`)

**Case.** A PR that edits only a preset is skipped and goes green, and the failure appears later on someone else's PR.

**Smallest fix.** Add `--extra www/sim --extra libs/wayfinder-sandbox/tests/parity` and `--extra assets/logo`.

## Summary of Changes

CI's `python` step also hashes `www/sim` and the sandbox parity files, and its `web` step `assets/logo`.
