# Design 33 prototype and harness (not for merge)

`libs/batman/src/engine.rs` on this branch picks the purge reset rule from
`WF_PRUNE_RULE`: `any` (default, today), `route` (design 33 §2), `adj`, `hop`,
`never`. It prints one `WFPRUNE` line to stderr per purge that pruned anything.
It links `std`, so it builds for the host only.

    experiments/design33/run.sh 60   # on agent/routing/purge-reset-prototype
    experiments/design33/run.sh 30   # on agent/routing/purge-reset-prototype-154

- `measure.py air`: `Node.tx_frames` / `tx_bytes` deltas summed over all nodes,
  divided by (nodes x seconds), from 60 s to the end of the run.
- `measure.py fail`: `sim/scenarios/failover.py`, function `run_failover`, `recovered_s`.
  A seed that raises `RuntimeError` is left out of the figures.
- `chain.py`: the design 29 section 6 redundant and chain meshes.
