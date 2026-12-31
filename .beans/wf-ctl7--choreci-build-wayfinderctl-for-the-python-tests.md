---
# wf-ctl7
title: 'chore(ci): build wayfinderctl for the python tests'
status: todo
type: task
priority: normal
tags:
    - agent::infra
created_at: 2026-12-22T18:00:00Z
updated_at: 2026-12-31T13:53:58Z
---

The only tests that send a request through `PyManagementServer.serve` and `LiveRun`'s management wiring are the `needs_ctl` cases in `sim/tests/test_live.py`: `wayfinderctl` reading a live node's routes (open and authenticated mesh), and a node's alarms being its own. They need the `wayfinderctl` binary, and CI's `test-python` job does not build it, so CI skips all three. They run and pass where it is built.

Python cannot stand in for the client: the management port uses TLS raw public keys, which its `ssl` module does not support.

Build `wayfinder-ctl` in `test-python` before pytest runs. The tests look for `target/debug/wayfinder-ctl` or a `wayfinderctl` on the `PATH`. The suite runs as the unprivileged `ci` user, so that user has to be able to execute it. `ci-cached.sh`'s fingerprint for the job must then cover `wayfinder-ctl` too, or a change to it would reuse an old pass.

Done when the job's JUnit report shows the three cases passed rather than skipped.

Found by the crew's review of PR 478.
