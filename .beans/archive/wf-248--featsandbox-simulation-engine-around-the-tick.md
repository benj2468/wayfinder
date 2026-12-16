---
# wf-248
title: 'feat(sandbox): simulation engine around the tick driver, host-tested (design 42, phase 1)'
status: completed
type: feature
tags:
    - 'agent::ml'
created_at: 2026-12-06T21:13:49Z
updated_at: 2026-12-08T05:23:25Z
---

Design: [`docs/design/42-browser-simulation-sandbox.md`](https://github.com/benj2468/wayfinder/blob/main/docs/design/42-browser-simulation-sandbox.md) (#238).

Phase 1 of the browser sandbox: the engine, host-only. No wasm bindings or page yet.

**Scope** (§3.2, §3.3)
- New root-workspace crate `libs/wayfinder-sandbox`, one `wayfinder_tick_driver::Driver` per node.
- The schema-1 scenario format (serde), validated up front against the §3.4 limits: 64 nodes, 8 jammers, 8 streams, 600 s. NaN and ∞ are rejected.
- Event queue on a virtual clock (tick cadence `i_min / 4` clamped to [10, 1000] ms), a port of `FreeSpacePathLoss`, `Medium` (FixedRate airtime, capture, half-duplex), `Jammer`, constant-rate streams, kill/revive (revive = fresh router), and a seeded portable PRNG.
- `Engine::new` / `run_until` / `snapshot`. Nothing after `new` may panic.

**Done when** test-first coverage of §4 phase 1 is green: convergence on a line of three, delivery across a grid, reroute after a kill, a reboot relearning routes, capture against a weaker collider, half-duplex loss, jammer footprint, and seed determinism. The PR also reports the wasm32 release size against the ≤600 KB gzipped budget.

---

_Migrated from GitHub issue [#248](https://github.com/benj2468/wayfinder/issues/248), opened by benj2468._
