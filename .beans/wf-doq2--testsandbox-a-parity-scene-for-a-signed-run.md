---
# wf-doq2
title: 'test(sandbox): a parity scene for a signed run'
status: todo
type: task
priority: low
tags:
    - area::sim
created_at: 2026-12-23T02:45:52Z
updated_at: 2026-12-23T02:45:52Z
---

wf-gm02 gave the sandbox signed runs (`Engine::signed`), but no parity scene compares one with the Python simulator. A banded comparison (tests/parity, sim/tests/test_sandbox_parity.py) does not need the two engines to share keys: Python's `security.py` derives identities by node name from a root seed, and the bands are statistical. What is missing is the harness side: each parity file needs a way to say it runs signed, the Rust test must call `Engine::signed`, and the Python test must enrol every node (`security.Mesh.enroll`) and require auth. Then the cost of signing (OGM size, Ed25519 drops) is held to the same bands in both engines.

- [ ] A `signed` flag in a parity file's `expect` block (not the scenario, which must not carry the secret)
- [ ] The Rust and Python parity tests honour it
- [ ] One signed scene (the failover preset) with bands from ten seeds
