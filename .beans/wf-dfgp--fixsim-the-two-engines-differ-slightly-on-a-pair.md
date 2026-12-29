---
# wf-dfgp
title: 'fix(sim): the two engines differ slightly on a pair that does not listen first'
status: completed
type: bug
priority: low
tags:
    - area::sim
created_at: 2026-12-22T18:30:00Z
updated_at: 2026-12-23T01:00:25Z
---

🤖 **ml-engineer**: found while checking the shared scenes of design 56 over more seeds.

On `libs/wayfinder-sandbox/tests/parity/two-way-deaf.json` (two nodes streaming at each other, no `csma`, `tx_delay_ms` 0) the Python engine delivers 0.085 and the sandbox 0.100, means of 80 seeds with standard errors of 0.002 and 0.003. That is too far apart to be chance. The five scenes with `csma` agree within chance over the same 80 seeds, so it is in the older path, or in something `csma` hides.

The cause is not known. One difference to check first: Python hands the router whole milliseconds (`_tick_node`), the sandbox microseconds. The scene's band covers both engines, so no test fails.

## Summary of Changes

🤖 **ml-engineer**: the cause was the nodes' MACs. `Simulation` numbers its
automatic MACs from 1 in file order (`sim/src/wayfinder_sim/scenario.py:359`,
`enumerate(node_list, start=1)`), and the sandbox numbered them from 0. A
router seeds its Trickle jitter from its MAC alone
(`libs/batman/src/engine.rs`, `jitter_seed`), so each engine ran a different
OGM schedule for the same node, and the same one in every seed. On this scene
the schedule decides how often a path goes stale (`select_path`'s
`path_stale` filter, the wf-q7ne mechanism): one node then stops sending for
~1.4 s, which clears the air for the other. That happened on 26 of 80 seeds
in the sandbox and 5 in Python. Without those seeds the engines agreed
(0.0849 / 0.0845).

The sandbox now numbers from 1 (`libs/wayfinder-sandbox/src/engine.rs`,
`Engine::new`). With the tick phases pinned and the channel noise off, the two
engines put the same frames on the air at the same instants, line for line,
and deliver the same packets (checked on the branch's first base, 9c576ab).

Re-measured on the branch merged with `main` at 5fdb215 (merge 6deb410, so
with #500's late-path ranking, #502's echo ratio and #509's random wait before
answering an OGM), seeds 0-79 of `two-way-deaf`, `wayfinder_py` freshly
rebuilt: sandbox 0.0910 ± 0.0025, Python 0.0871 ± 0.0020 (standard errors). The
gap is 0.0039 against a combined standard error of 0.0032, about one standard
error. On the same base with the old numbering from 0, the sandbox gives
0.1007 ± 0.0032, about four standard errors from Python, so the fix still
accounts for the gap.

Parity of the OGM schedule is claimed for unsigned runs only. A signed run
(#511) takes each node's MAC from its key's certificate
(`libs/wayfinder-sandbox/src/credentials.rs`, `Credentials::mac`), and the
Python simulator has no signed twin to compare it with (wf-doq2).

Ruled out on the way: the router's clock resolution (truncating the sandbox's
to whole ms moved nothing), the order of `RxEnd` and `TxDone` at one instant,
and a stale `wayfinder_py` build.

The "Kill a relay" preset stays on seed 5: on the base above it still tells
its story with the nodes numbered from 1 (the stream goes team-n12-n01-hq,
loses packets at the kill and recovers by 61 s).
