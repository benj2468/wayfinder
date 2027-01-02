---
# wf-ssyp
title: 'fix(test): wayfinder-test steps machines and switches in HashMap order, so a run differs between invocations'
status: todo
type: bug
priority: low
tags:
    - agent::routing
created_at: 2027-01-02T08:17:51Z
updated_at: 2027-01-02T08:17:51Z
---

`TestHarness::tick` steps `self.machines.values_mut()` and `self.switches.values_mut()` (`libs/wayfinder-test/src/driver.rs:180`, `:184`), and `Switch::port_ids` returns `self.ports.keys()` (`libs/wayfinder-test/src/switch.rs:262`). All three are `std::collections::HashMap`, whose iteration order is seeded per process, so the order in which nodes take delivery and emit within a step, and any per-port setup a test keys on `port_ids` order, changes from one invocation to the next.

Every routing test in `wayfinder-test` rides on `tick`, so a failure that depends on that order may not reproduce when rerun. Seen in wf-zs1n's scratch runs (PR #771): the same configuration relayed between senders in some invocations and not in others.

Likely fix: `BTreeMap` (or a sorted key list) for `machines`, `switches` and `ports`, so order follows names and port ids. A regression test: two harnesses built from one config, run the same steps, produce the same per-port frame sequence.
