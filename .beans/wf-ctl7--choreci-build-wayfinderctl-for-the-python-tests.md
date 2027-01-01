---
# wf-ctl7
title: 'chore(ci): build wayfinderctl for the python tests'
status: completed
type: task
priority: normal
tags:
    - agent::infra
created_at: 2026-12-22T18:00:00Z
updated_at: 2026-12-31T23:05:40Z
---

The only tests that send a request through `PyManagementServer.serve` and `LiveRun`'s management wiring are the `needs_ctl` cases in `sim/tests/test_live.py`: `wayfinderctl` reading a live node's routes (open and authenticated mesh), and a node's alarms being its own. They need the `wayfinderctl` binary, and CI's `test-python` job does not build it, so CI skips all three. They run and pass where it is built.

Python cannot stand in for the client: the management port uses TLS raw public keys, which its `ssl` module does not support.

Build `wayfinder-ctl` in `test-python` before pytest runs. The tests look for `target/debug/wayfinder-ctl` or a `wayfinderctl` on the `PATH`. The suite runs as the unprivileged `ci` user, so that user has to be able to execute it. `ci-cached.sh`'s fingerprint for the job must then cover `wayfinder-ctl` too, or a change to it would reuse an old pass.

Done when the job's JUnit report shows the three cases passed rather than skipped.

Found by the crew's review of PR 478.

## Summary of Changes

`test-python` now runs `cargo build -p wayfinder-ctl` before pytest (`.github/workflows/ci.yml`, the `ci-cached.sh python` step), which puts the binary at `target/debug/wayfinder-ctl`, where `needs_ctl` in `sim/tests/test_live.py` looks. It is built as root with the default mode, so the `ci` user can run it. The step's input hash now covers wayfinder-ctl's crate closure too, through a new `--also-package` option in `scripts/ci-input-hash.py`, so a change to the client invalidates an old pass. Locally (aarch64-linux) the three cases pass once the binary is built. The PR's own `test-python` JUnit report is the CI evidence.
