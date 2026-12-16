---
# wf-249
title: 'feat(sim): run sandbox scenarios in the Python simulator, with a parity test (design 42, phase 2)'
status: completed
type: feature
tags:
    - 'agent::ml'
created_at: 2026-12-06T21:13:51Z
updated_at: 2026-12-15T04:43:42Z
---

Design: [`docs/design/42-browser-simulation-sandbox.md`](https://github.com/benj2468/wayfinder/blob/main/docs/design/42-browser-simulation-sandbox.md) (#238).

Depends on wf-248.

**Scope** (§3.3, §5): `wayfinder_sim.sandbox.load(path)` builds a `Simulation` from a schema-1 scenario file. A CI parity test runs the failover preset through both engines over 10 seeds (steady-state delivery within ±3 points, median reroute time within ±25%, same qualitative outcome), plus a jammer-on-the-gateway case. Ported models cite their source on both sides.

---

_Migrated from GitHub issue [#249](https://github.com/benj2468/wayfinder/issues/249), opened by benj2468._
