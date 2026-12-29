---
# wf-pbnl
title: 'ci: skip build-static, test-rust and clippy when their inputs have not changed'
status: todo
type: task
priority: normal
tags:
    - area::ci
    - area::infra
    - effort::M
created_at: 2026-12-29T01:04:13Z
updated_at: 2026-12-29T01:04:13Z
---

`build-static`, `test-rust` and `build` never skip, though they compile most of the workspace. The jobs that use `scripts/ci-cached.sh` skip about half the time (50% for the boards, 51% for `build-web`).

98 of 240 PR runs changed nothing under `libs/`, `bins/`, `nix/`, `containers/`, `.github/` or the root Cargo and flake files. In those runs `build-static` took 512 job-minutes, `test-rust` 495 and `build` 149: 15% of all PR minutes. About half of that is Markdown-only PRs, which wf-6bdz covers, so do that one first.

- The comment on `build-static` says that Nix skips the build when its inputs are unchanged. It does not: the static binaries have the commit compiled in (`mkWayfinderStatic`), so all three are rebuilt for every commit. Correct the comment.
- `ci-cached.sh` hashes one package and what it depends on. The workspace jobs need every member, and `test-rust` needs the files that tests read outside their crates too (the sandbox parity tests read `sim`). Missing one lets a stale pass hide a failure, which is how wf-rddt happened.
- `test-rust` on `main` must still run, because it makes the coverage report.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.
