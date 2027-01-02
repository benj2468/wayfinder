---
# wf-ssyp
title: 'fix(test): wayfinder-test steps machines and switches in HashMap order, so a run differs between invocations'
status: completed
type: bug
priority: low
tags:
    - agent::routing
created_at: 2027-01-02T08:17:51Z
updated_at: 2027-01-02T14:18:29Z
---

`TestHarness::tick` steps `self.machines.values_mut()` and `self.switches.values_mut()` (`libs/wayfinder-test/src/driver.rs:180`, `:184`), and `Switch::port_ids` returns `self.ports.keys()` (`libs/wayfinder-test/src/switch.rs:262`). All three are `std::collections::HashMap`, whose iteration order is seeded per process, so the order in which nodes take delivery and emit within a step, and any per-port setup a test keys on `port_ids` order, changes from one invocation to the next.

Every routing test in `wayfinder-test` rides on `tick`, so a failure that depends on that order may not reproduce when rerun. Seen in wf-zs1n's scratch runs (PR #771): the same configuration relayed between senders in some invocations and not in others.

Likely fix: `BTreeMap` (or a sorted key list) for `machines`, `switches` and `ports`, so order follows names and port ids. A regression test: two harnesses built from one config, run the same steps, produce the same per-port frame sequence.

## Summary of Changes

`TestHarness::machines` and `::switches` and `Switch`'s port table are now
`BTreeMap`s, so the harness steps nodes by name and each switch drains and
floods its ports by id, every run. The nodes are boxed in the map: moving a
`TestRouter` by value through `BTreeMap`'s insert overflowed the 2 MiB test
thread stack. `TapConfig`s and the ident map are only looked up, so they stay
`HashMap`s.

Called from `TestHarness::tick` and `poll_due` (`libs/wayfinder-test/src/driver.rs`),
which every harness test rides on, and from `Switch::tick` and
`forward_targets` (`libs/wayfinder-test/src/switch.rs`). Pinned by
`the_same_config_run_twice_gives_the_same_frames`.
