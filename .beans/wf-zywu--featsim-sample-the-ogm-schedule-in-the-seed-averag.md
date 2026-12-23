---
# wf-zywu
title: 'feat(sim): sample the ogm schedule in the seed-averaged sweeps, and re-measure what moves'
status: todo
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T16:15:28Z
updated_at: 2026-12-23T16:15:28Z
---

🤖 **ml-engineer**: follow-up to wf-k9ff. `Simulation(mac_seed=...)` and the sandbox's optional `mac_seed` let a run's seed reach a router's Trickle jitter, but nothing passes it yet, so every published seed-averaged result still samples one OGM schedule per node.

To do, one result per PR so each move can be read:
- Give `randomise.build_simulation()` a `mac_seed` argument and have the sweeps that average over seeds (reroute, jammer, jam-detect, convergence, mobility, the ml dataset generator) pass `mac_seed=seed`; re-run each and correct its README/www/sim numbers.
- Decide per preset/showcase whether its pinned seed (e.g. `failover.SANDBOX_SEED`) keeps fixed MACs or moves: a preset tuned on one schedule may lose the effect it shows.
- Signed runs have the same gap: a credentialed node's MAC comes from its key (`Credential.seed` in Python, the run secret in the sandbox), not the run seed.
- Then consider making `mac_seed` default to `seed`.

Measured so far (README.sim.md, 'A seed does not pick the OGM schedule unless asked'): over 200 seeds of each parity scene no mean moved by more than two standard errors, and neither did the across-seed spread measurably: with four schedule draws and bootstrap intervals, every draw's sd interval overlaps the fixed MACs' on two-way-deaf and the grid, and the grid's sd is set by one or two outlier runs in 200. So expect small moves; a scene that turns on OGM timing may still move more.
