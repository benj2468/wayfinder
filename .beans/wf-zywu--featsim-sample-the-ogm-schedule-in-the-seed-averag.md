---
# wf-zywu
title: 'feat(sim): sample the ogm schedule in the seed-averaged sweeps, and re-measure what moves'
status: completed
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T16:15:28Z
updated_at: 2026-12-30T04:07:44Z
---

🤖 **ml-engineer**: follow-up to wf-k9ff. `Simulation(mac_seed=...)` and the sandbox's optional `mac_seed` let a run's seed reach a router's Trickle jitter, but nothing passes it yet, so every published seed-averaged result still samples one OGM schedule per node.

To do (one result per PR at first; the last six sweeps and the default moved together in one PR, because the shared code and the default change them all at once):
- Give `randomise.build_simulation()` a `mac_seed` argument and have the sweeps that average over seeds (reroute, jammer, jam-detect, convergence, mobility, the ml dataset generator) pass `mac_seed=seed`; re-run each and correct its README/www/sim numbers.
- Done (see Progress): decide per preset/showcase whether its pinned seed (e.g. `failover.SANDBOX_SEED`) keeps fixed MACs or moves: a preset tuned on one schedule may lose the effect it shows.
- Signed runs have the same gap: a credentialed node's MAC comes from its key (`Credential.seed` in Python, the run secret in the sandbox), not the run seed.
- Done (see Progress): make `mac_seed` default to `seed`.

Measured so far (README.sim.md, 'A seed picks the OGM schedule too'): over 200 seeds of each parity scene no mean moved by more than two standard errors, and neither did the across-seed spread measurably: with four schedule draws and bootstrap intervals, every draw's sd interval overlaps the fixed MACs' on two-way-deaf and the grid, and the grid's sd is set by one or two outlier runs in 200. So expect small moves; a scene that turns on OGM timing may still move more.

## Progress

- `pulse_jam_sweep.py` is done: `run_sweep` passes `mac_seed=seed + mac_offset`. Here the fixed MACs did bias a figure: CR 4/7's cost at SF9 with no jammer read 13.6 points and is 8 to 9 on four schedule draws (seeds 0-49). No conclusion under the jammer changed. Numbers are in `sim/README.sim.md`.
- `mobility_sweep.py` is done: `run_sweep` passes `mac_seed=seed + mac_offset`. The fixed MACs biased only its advert cost, by about 0.5%; no route share moved measurably. Numbers are in `sim/README.sim.md`.
- Not listed above, found while doing it: `compromised_sweep.py`, `fading_sweep.py`, `anti_jam_sweep.py` and `hopping_sweep.py` also average over seeds on the fixed MACs.
- `convergence_sweep.py` is done: `run_sweep` passes `mac_seed=seed + mac_offset`. The fixed MACs biased its advert cost by about 1% (+0.13 frames/s/radio at 200-2000 ms, SE 0.01) and no time measurably. Numbers are in `sim/README.sim.md`. Its headline now needs 15 fields per depth, because a 7-field median moved from 1.0 to 7.6 s on re-rolled dice.
- `build_simulation(mac_seed=)` and `reroute_sweep.py` are done (`run_sweep` passes `mac_seed=seed + mac_offset` to the flow pick and every run). No reroute time was measurably biased, but one 40-seed run moves its medians by seconds on any re-roll, and the gain of its headlined 1000 ms keep-alive over adverts alone is not resolved even over eight draws. On the four schedule draws alone only 250 ms is shown to heal sooner; 500 ms needs the channel draws pooled in. Numbers are in `sim/README.sim.md`.
- The default is done: `Simulation` draws each run's schedule from its `seed` unless given a `mac_seed`, so no sweep has to ask. `FIXED_MACS` is the old behaviour, which a sandbox file without a `mac_seed` keeps, so both engines and every preset still match. All ten sweeps share `sweep.run_over` and `sweep.arguments`, and each takes `--mac-offset`.
- Presets and showcases: sandbox files keep the fixed MACs, so every preset shows what it was tuned to show. The showcases run on drawn schedules; `failover.SHOWCASE_SEED` was re-pinned to 17, and the single-run headlines that moved are wf-1s7d.
- Re-measured with it, conclusions unchanged: hopping, compromised, jam-detect (four draws each), jammer (three) and `delivery_reports.py`'s honest fields (two), with the numbers in each script's docstring; fading, in design 57. Jam-detect's false-alarm rate at 2 records is withdrawn as unresolved.
- Anti-jam is re-measured in full on two draws, with the numbers in its docstring and a note in design 53 §2. The order of the responses holds for every attack. One claim did not: after a jammer on every channel not all 40 fields are whole again within 55 s. That was too small a sample and not a later change (wf-r3gp), and a radio or two can stay apart for minutes (wf-7bj6).
- Found on the way: past the originator table, delivery to HQ depends on the schedule (wf-4s5x).
- Signed runs are done: `captured_device.mesh` draws the mesh root from the seed, and `captured_device.py`, `selective_forwarding.py` and `delivery_reports.py` take `--mac-offset`. Re-measured on four draws, with the numbers in each docstring: no conclusion moved. The red-team battery's outsider sweeps are wf-94t4.
- The `ml` results computed from labels are re-measured on drawn schedules (wf-c02w).
- The link-forecast and next-hop-choice tables are done (wf-lob3). The drawn schedule did not move them by more than 0.002 in regret; two router changes did.

## Summary of Changes

wf-lob3's pull request re-measured the last tables on this list. Every seed-averaged sweep, signed run and `ml` table is now measured on schedules drawn from the seed (`Simulation`'s `mac_seed` default, `sim/src/wayfinder_sim/scenario.py`). The lab pages' single-run headlines are wf-1s7d.
