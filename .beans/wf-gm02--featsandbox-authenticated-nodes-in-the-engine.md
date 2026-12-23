---
# wf-gm02
title: 'feat(sandbox): authenticated nodes in the engine'
status: todo
type: feature
priority: normal
tags:
    - area::sim
    - type::security
created_at: 2026-12-23T00:30:00Z
updated_at: 2026-12-23T00:30:00Z
parent: wf-g4me
---

The first half of phase 2 of `docs/design/60-attack-game.md` (§3.2). Useful to the sandbox without the game.

- [ ] An optional `auth` field in the scenario format, in the Rust engine and the Python loader. Absent means today's behaviour, bit for bit.
- [ ] Each node gets a keypair, its derived MAC, a certificate, an epoch and a session entropy, all from the match seed.
- [ ] `wayfinder_log::uptime_ms` works on `wasm32-unknown-unknown`. Today it reads `std::time::Instant`, which aborts there, so the first alarm an authenticated node raises kills the module. Found by running a prototype under node.
- [ ] Each node has its own alarm board, so nodes in one process do not share one.
- [ ] A parity scene that runs signed in both engines, and a wasm test that runs signed to the end.
- [ ] Profile the signed run, which took 13 to 14 s in wasm against 0.5 to 0.6 s unsigned (18 nodes, 120 s match). File what is worth speeding up.
