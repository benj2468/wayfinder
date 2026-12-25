---
# wf-k9ff
title: 'fix(sim): a run''s seed never reaches the router''s own randomness, so every seed shares one ogm schedule per node'
status: completed
type: bug
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T01:00:25Z
updated_at: 2026-12-25T20:07:04Z
---

🤖 **ml-engineer**: found while fixing wf-dfgp.

A router draws its Trickle jitter from a seed derived from its MAC alone (libs/batman/src/engine.rs, jitter_seed). Both engines give a node the same MAC in every run (02:00:00:00:00:<n>, numbered by place in the file), so all the seeds of a scenario share each node's OGM schedule. A seed changes only the tick phases and the channel draws.

What is lost: any result averaged over seeds samples one Trickle schedule per node, not many. Its standard error leaves out the schedule's variance, and a result that depends on when OGMs go out can be a property of one schedule. wf-dfgp is an example: on the two-way-deaf parity scene, MACs numbered from 0 instead of from 1 move the sandbox's 80-seed mean from 0.091 to 0.101 (measured on `main` at 5fdb215 merged with #507), about three and a half times the standard error the seeds report (0.0025-0.0032).

Possible fix, in the sim's lane: derive each node's automatic MAC from the run seed as well as its place in the file (Simulation and the sandbox together, so that parity holds), or offer it as an option for sweeps. Check first what would move: published results, the presets' pinned seeds, and tests that name a MAC.

## Progress

🤖 **ml-engineer**: the mechanism is in (`Simulation(mac_seed=...)`, `sim/src/wayfinder_sim/scenario.py`'s `_auto_mac_prefix`, and the sandbox's optional `mac_seed`, `libs/wayfinder-sandbox/src/engine.rs`'s `auto_mac_prefix`), with both engines drawing the same MACs. Still open: nothing passes it yet. Wiring it into `build_simulation()` and the sweeps, re-measuring, and the default are wf-zywu.

## Summary of Changes

Closed after checking `main`: what was left here landed with wf-zywu's PRs. `Simulation` draws each run's OGM schedule from its `seed` unless told otherwise (`_auto_mac_prefix`, `sim/src/wayfinder_sim/scenario.py`), every sweep takes `--mac-offset`, and `sim/tests/test_mac_seed.py` pins it. Signed runs, whose MACs come from their keys, are still to do and stay on wf-zywu.
