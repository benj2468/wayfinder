---
# wf-doq2
title: 'test(sandbox): a parity scene for a signed run'
status: completed
type: task
priority: low
tags:
    - agent::ml
created_at: 2026-12-23T02:45:52Z
updated_at: 2027-01-02T10:10:54Z
---

wf-gm02 gave the sandbox signed runs (`Engine::signed`), but no parity scene compares one with the Python simulator. A banded comparison (tests/parity, sim/tests/test_sandbox_parity.py) does not need the two engines to share keys: Python's `security.py` derives identities by node name from a root seed, and the bands are statistical. What is missing is the harness side: each parity file needs a way to say it runs signed, the Rust test must call `Engine::signed`, and the Python test must enrol every node (`security.Mesh.enroll`) and require auth. Then the cost of signing (OGM size, Ed25519 drops) is held to the same bands in both engines.

- [x] A `signed` flag in a parity file's `expect` block (not the scenario, which must not carry the secret)
- [x] The Rust and Python parity tests honour it
- [x] One signed scene (the failover preset) with bands from ten seeds

## Summary of Changes

- `expect.signed` in a parity file: read by `libs/wayfinder-sandbox/tests/parity.rs` (`Expect::signed`, which builds the run with `Engine::signed`) and by `sim/tests/test_sandbox_parity.py` (which passes a `Mesh` to `sandbox.parse`).
- `wayfinder_sim.sandbox.parse(doc, mesh=…)` enrols every node under `mesh` (`Credential()`) and hands the mesh to `Simulation`, the twin of `Engine::signed`.
- `tests/parity/failover-signed.json`: the kill-a-relay preset, signed, seeds 0-9, each its own mesh (root: the seed repeated, so each seed draws its own MACs and OGM schedule). Delivered 0.933 (Rust engine) and 0.928 (simulator), against 0.978 and 0.973 unsigned; the band [0.905, 0.95] excludes an unsigned run, so a dropped flag fails. Transmissions agree too (about 32.8k per run signed, 23.3k unsigned, in both). No CSMA in the preset, so retries are 0 in both.
