---
# wf-q7ne
title: 'fix(routing): one lost OGM while Trickle backs off can expire a working route'
status: completed
type: bug
priority: high
tags:
    - 'area::routing'
created_at: 2026-12-22T01:20:00Z
updated_at: 2026-12-24T04:00:00Z
---

🤖 **ml-engineer**: found while tracing lost pings on the docker mesh.

A path expires after `MAX_MISSED_OGMS` (6) times its learned interval, and `blend_interval_ms` says six "comfortably exceeds Trickle's doubling factor (2)". That covers the *next* interval, not a lost OGM. While the sender backs off, its intervals run I, 2I, 4I, 8I. The path has learned I at most, so its budget is 6I:

- One OGM lost: the next is due after 2I + 4I = 6I, right at the budget. Jitter decides.
- Two lost: 2I + 4I + 8I = 14I, well past it.

## Measured

Driving `BatmanEngine` with a real `TrickleTimer` (1 s to 32 s, the defaults) on a virtual clock, 2,000 seeds per row, with the losses starting after 3 to 6 OGMs heard:

| OGMs lost in a row | route expired | mean time without it |
|---|---|---|
| 0 | 0 | - |
| 1 | 771 (39%) | 4.0 s |
| 2 | 1742 (87%) | 19.0 s |
| 3 | 1959 (98%) | 39.7 s |

## Seen on the docker mesh

Repeats on a GitHub runner (d1 - m1 - r1, m1 paused about 17 s with `docker pause`, then unpaused; run 50939363129), with debug logs. `topology.py shape m1-r1 --loss 20 --delay 5` makes the lossy link:

- Link shaped to 20% loss: 16 s after m1 returned, m1 logged that d1 "has no live route", and pings stopped for 8.7 s until d1's next OGM. ARP entries and next-hop proofs were good throughout.
- Clean link: m1 had expired r1 by the time it returned, and pings stopped for 1.9 s.

The outage lasts until the sender's next OGM, because only the node that lost the route resets its Trickle timer. The sender has seen no change and stays backed off, up to 32 s.

## To decide

The budget has to cover the lost OGMs *and* the doubling. Options: a budget computed from the doubling sequence, the sender advertising its current interval in the OGM, or a node that loses a route asking its neighbours to send again. A larger budget keeps dead paths longer, which is wf-166's problem, so weigh them together. Also related: wf-227 (loss stretches the learned interval).

First step: a failing test in `engine_tests.rs`'s `route_expiry` module that backs a `TrickleTimer` off, drops one OGM, and asserts `next_hop` still answers.

## Design (2026-12-23)

Design 62 Part A (`docs/design/62-fading-silent-routes-and-links.md`), once merged, is the spec for this.

## Summary of Changes

Design 62's Part A, in `libs/batman`:

- A path silent for more than three learned intervals (`SINK_AFTER_OGMS`) ranks below any path with a newer OGM number.
- It is dropped after six intervals, as before, or after as long as two lost OGMs can take while the sender backs off, whichever is longer. Settled paths are dropped exactly when they were.
- All four relays go through `relay_next_hop`, which never picks the neighbour the packet came from.

Where the shipped paths reach it, in `libs/batman/src/engine.rs`. Every node calls these through `BatmanEngine::handle_rx` and `next_hop`, on every target:

- `path_stale` (drops): `select_path` (`engine.rs:211`), `next_hop_unproven_ok` (`engine.rs:537`, certificates only) and `purge_stale` (`engine.rs:1007`).
- `path_late` (sinks): `select_path` (`engine.rs:218`) and `best_ranked` (`engine.rs:282`), which `select_path` ends in.
- `relay_next_hop`: `handle_unicast` (`engine.rs:2468`), `handle_mcast` (`engine.rs:2582`), `handle_credential_control` (`engine.rs:2709`) and `handle_echo` (`engine.rs:2775`).
