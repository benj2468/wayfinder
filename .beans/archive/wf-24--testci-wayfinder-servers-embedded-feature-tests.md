---
# wf-24
title: 'test(ci): wayfinder-server''s embedded-feature tests never run in CI'
status: completed
type: task
priority: normal
tags:
    - 'area::infra'
    - 'effort::S'
    - 'type::test-ci'
created_at: 2026-09-28T04:40:41Z
updated_at: 2026-09-28T04:40:45Z
---

> Imported from GitLab wf-22, opened 2026-08-27, closed 2026-09-12.

## Summary

`libs/wayfinder-server/src/embedded.rs` carries its own test module — including
the regression tests for the `GetLogs` heap-exhaustion reset (the `encoded_len()
> MAX_FRAME_LEN` pre-encode guard, `embedded.rs:202`) — but every one of those
tests is behind `#[cfg(feature = "embedded")]`.

CI's `test:run:rust` job runs
`cargo llvm-cov nextest --profile ci --workspace` on **default features only**.
`embedded` is not a default feature, so none of those tests has ever executed in
the pipeline. They only run if someone remembers:

```bash
cargo test -p wayfinder-server --features embedded
```

The code they cover is exactly the code that runs on a board with no debug probe
attached, where a regression is hardest to observe.

## What's needed

- [ ] Add the `embedded`-feature test run to CI, alongside the existing
      `build:web` precedent (which already special-cases
      `cargo nextest run -p wayfinder-web --features mock-node` for the same
      reason).
- [ ] While there, sweep for other non-default features whose tests the
      workspace run misses, and either wire them in or record why not. The
      `embedded` feature is the one confirmed today; it is unlikely to be alone.

## Note

`--all-features` is not the answer for this crate — `embedded` and the `std`
TLS transport are not meant to be enabled together. A separate invocation, as
`build:web` does, is the shape that fits.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Done. CI's `test:run:rust` now runs the `embedded` feature as a second invocation against the same coverage profile (`.gitlab-ci.yml:280-287`):

```
cargo llvm-cov nextest --profile ci --workspace --no-report
cargo llvm-cov nextest --profile ci -p wayfinder-server --features embedded --no-report
cargo llvm-cov report --cobertura --output-path coverage.xml
```

Two details worth recording, both as the issue argued for: it is a separate *invocation* rather than `--all-features` (`embedded` and the `std` TLS transport are not meant to be on together), and it feeds the same `--no-report` profile data so the thirteen embedded tests count toward coverage instead of being run in a job whose numbers are thrown away. The in-file comment cites this issue.

The second bullet — sweeping for other non-default features the workspace run misses — came back with `wayfinder-web`'s `mock-node` (already special-cased in `build:web`, `.gitlab-ci.yml:261-262`) and nothing else. Both confirmed cases are now wired; reopen against a specific feature if another turns up.

---

_Migrated from GitHub issue [#24](https://github.com/benj2468/wayfinder/issues/24), opened by benj2468._
