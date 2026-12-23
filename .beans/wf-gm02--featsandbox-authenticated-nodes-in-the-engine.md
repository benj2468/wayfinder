---
# wf-gm02
title: 'feat(sandbox): authenticated nodes in the engine'
status: completed
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T00:30:00Z
updated_at: 2026-12-23T03:10:00Z
---

The attack game (`benj2468/wayfinder-game`) runs matches on this crate's engine. Players will later write bots that transmit, and forged frames win trivially against today's unauthenticated nodes.

- [x] ~~An optional `auth` field in the scenario format~~ A signed run is a constructor, `Engine::signed(scenario, secret)`; see below.
- [x] Each node gets a keypair, its derived MAC, a certificate, an epoch and a session entropy, all from a 32-byte match secret in `auth` through a keyed hash with a label per use. Never from the 64-bit scenario seed or `Rng`. Session entropy is keyed per node and boot. A test that changing only the seed changes no key, and that a rebooted node gets new entropy.
- [x] `wayfinder_log::uptime_ms` works on `wasm32-unknown-unknown`. Today it reads `std::time::Instant`, which aborts there, so the first alarm an authenticated node raises kills the module. Found by running a prototype under node.
- [x] Each node has its own alarm board, so nodes in one process do not share one.
- [x] A wasm test that runs signed to the end (`web/smoke.mjs`). A parity scene for a signed run is not here: it needs no shared keys, but the parity harness (Rust and Python) must learn to run a scene signed. Filed as wf-doq2.
- [x] Profile the signed run, which took 13 to 14 s in wasm against 0.5 to 0.6 s unsigned (18 nodes, 120 s match). File what is worth speeding up.

## Summary of Changes

- `Engine::signed` enrols every node under one root, with every key derived from a 32-byte secret (`src/credentials.rs`). The secret stays out of the scenario file because the game's server must keep it to itself while the file is public. So the file format, the Python loader and the parity scenes are unchanged. No scene compares a signed run between the two engines yet; that is wf-doq2. Design 42 §3.7 records the decisions.
- `Engine::add_attacker` and friends: radios with no router, which hear, jam, move and send any bytes. One that only listens leaves the run exactly as it was, and a jam of no time is refused.
- `wayfinder_log::uptime_ms` answers 0 on `wasm32-unknown-unknown`, and each node has its own alarm board.
- Profile: a signed match (18 nodes, 120 s) takes 1.6 s natively and 3.5 s in wasm under node, against 0.15 s and 0.23 s unsigned. About 70% of it is Ed25519 verification of OGMs. That is fast enough for the game, so nothing is filed.
