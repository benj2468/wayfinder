---
# wf-gm02
title: 'feat(sandbox): authenticated nodes in the engine'
status: draft
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T00:30:00Z
updated_at: 2026-12-23T00:30:00Z
---

The attack game (`benj2468/wayfinder-game`) runs matches on this crate's engine. Players will later write bots that transmit, and forged frames win trivially against today's unauthenticated nodes. A draft until the game is ready for bots; nothing else needs it.

- [ ] An optional `auth` field in the scenario format, in the Rust engine and the Python loader. Absent means today's behaviour, bit for bit.
- [ ] Each node gets a keypair, its derived MAC, a certificate, an epoch and a session entropy, all from a 32-byte match secret in `auth` through a keyed hash with a label per use. Never from the 64-bit scenario seed or `Rng`. Session entropy is keyed per node and boot. A test that changing only the seed changes no key, and that a rebooted node gets new entropy.
- [ ] `wayfinder_log::uptime_ms` works on `wasm32-unknown-unknown`. Today it reads `std::time::Instant`, which aborts there, so the first alarm an authenticated node raises kills the module. Found by running a prototype under node.
- [ ] Each node has its own alarm board, so nodes in one process do not share one.
- [ ] A parity scene that runs signed in both engines, and a wasm test that runs signed to the end.
- [ ] Profile the signed run, which took 13 to 14 s in wasm against 0.5 to 0.6 s unsigned (18 nodes, 120 s match). File what is worth speeding up.
