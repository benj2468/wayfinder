---
# wf-pbnl
title: 'ci: skip build-static, test-rust and clippy when their inputs have not changed'
status: completed
type: task
priority: normal
tags:
    - effort::M
    - agent::infra
created_at: 2026-12-29T01:04:13Z
updated_at: 2027-01-01T04:05:36Z
---

`build-static`, `test-rust` and `build` never skip, though they compile most of the workspace. The jobs that use `scripts/ci-cached.sh` skip about half the time (50% for the boards, 51% for `build-web`).

98 of 240 PR runs changed nothing under `libs/`, `bins/`, `nix/`, `containers/`, `.github/` or the root Cargo and flake files. In those runs `build-static` took 512 job-minutes, `test-rust` 495 and `build` 149: 15% of all PR minutes. About half of that is Markdown-only PRs, which wf-6bdz covers, so do that one first.

- The comment on `build-static` says that Nix skips the build when its inputs are unchanged. It does not: the static binaries have the commit compiled in (`mkWayfinderStatic`), so all three are rebuilt for every commit. Correct the comment.
- `ci-cached.sh` hashes one package and what it depends on. The workspace jobs need every member, and `test-rust` needs the files that tests read outside their crates too (the sandbox parity tests read `sim`). Missing one lets a stale pass hide a failure, which is how wf-rddt happened.
- `test-rust` on `main` must still run, because it makes the coverage report.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.

## Summary of Changes

`build` (workspace clippy), `test-rust` and `build-static` now skip through `scripts/ci-cached.sh` when the same inputs already passed:

- `.github/workflows/ci.yml:318`: `build`, over every workspace member (`ci-input-hash.py --workspace`, new) plus `assets`, `bins`, `.config` and `www/sim/sandbox/presets`, which its crates read from outside a crate (the board crates' `memory.x`, `partitions.csv` and `Cargo.toml`, among them). Its cache key says `workspace`, because `restore-keys` is a prefix match and `ci-passed-build-` also matched `build-embedded`'s cache.
- `.github/workflows/ci.yml:759`: `test-rust`, over every member plus `assets`, `bins`, `.config` and `www/sim/sandbox/presets`, which its tests read from outside a crate. A board-only PR therefore runs both jobs, as before. `scripts/tests/test_ci_workflow.py` finds those reads in the sources rather than from a hand list. `main` always runs (`CI_CACHED_ALWAYS`, `:743`) for coverage, and its pass writes the marker a PR skips on.
- `.github/workflows/ci.yml:379`: `build-static`, over nix/default.nix's `crateRoots` and the Nix files, as paths only, because the bare runner has no `cargo`. The comment that said Nix already skipped it is corrected.

The job bodies moved into `scripts/ci-test-rust.sh` and `scripts/ci-build-static.sh`, which the steps also hash.
