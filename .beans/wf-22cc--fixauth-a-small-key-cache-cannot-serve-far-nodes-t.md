---
# wf-22cc
title: 'fix(auth): a small key cache cannot serve far nodes'' tracked traffic or lazy certificates'
status: todo
type: bug
priority: normal
tags:
    - area::auth
created_at: 2026-12-25T01:15:38Z
updated_at: 2026-12-26T00:45:00Z
---

🤖 Left over from wf-k3y5, which keeps the keys of neighbours in use. By reading the code; not measured.

A key for a node several hops away is never held (`hold_key`, `libs/wayfinder/src/auth/pairwise.rs`), so on a node that hears more originators than it has key slots it is displaced and comes back with that originator's next advert. Two features need such keys:

- **Tracked traffic (design 46).** Without the key a frame goes untagged and reads as lost. Holding on a verified end-to-end tag is not safe as it stands: a recorded frame's tag verifies again, and only the receiver's ledger refuses it.
- **`lazy_cert_distribution`** (off by default). A node needs every originator's certificate to verify its adverts, so a full cache keeps asking for them.

Before wf-k3y5 the first originators cached kept their slots for good and the rest shared one.

🤖 **Measured, in simulation.** #592 first proposed to close this. It stays open, because a second set of runs showed a much bigger loss.

**Tracked traffic cannot be hit on any node we ship.** No board profile sets `tracked_dests` or `reporting_sources`, so both are 0 (`libs/interfaces/src/lib.rs:122`), and `wayfinder-tap` holds 1,024 keys. This is from reading the code. What is left is lazy certificates.

**Lazy certificates lose most when many radios talk to one.** `key-cache/run.py` on `agent/security/key-cache-measurements`, run against `main` at `d24e56ee`. 30 radios, 60 s, 6 seeds a row, every radio with the same number of slots. Delivery, mean and worst run:

| layout | certificates | key slots | to a random radio | to one common radio |
| --- | --- | --- | --- | --- |
| grid | lazy | 64 | 99.7% (99.2%) | 99.9% (99.7%) |
| grid | lazy | 16 | 97.1% (95.2%) | **86.6% (48.4%)** |
| grid | lazy | 8 | 93.2% (78.7%) | **80.9% (22.0%)** |
| grid | full | 16 | 100.0% (99.9%) | 99.9% (99.5%) |
| dense | lazy | 64 | 99.8% (99.7%) | 99.9% (99.7%) |
| dense | lazy | 16 | 97.9% (96.4%) | **84.3% (8.6%)** |
| dense | full | 16 | 99.4% (98.1%) | 99.7% (99.4%) |

The loss comes in whole outages: of the 12 runs with 16 slots, 2 lost more than half of the traffic to the common radio, and 7 lost less than 1%. The cause of those outages is not traced. A first set of runs with random pairs only (`wf-k3y5/run.py` on `claude/project-thread-2ax8ea`, 10 seeds) gave 97.6% with 16 slots, and hid this.

**Not measured:** LoRa, moving radios and real boards. Lazy certificates are off by default and meant for slow links such as LoRa.

**To repeat it:** set `MAX_NEIGHBOR_KEYS` (`libs/wayfinder/src/auth/mod.rs`) and `neighbor_keys` of `default` (`libs/wayfinder/src/lib.rs`) to the number of slots, set `lazy_cert_distribution` to `true` in the router's constructor in that file, and rebuild `wayfinder-py`. Seeds 3 (grid) and 2 (dense) show the outages.
