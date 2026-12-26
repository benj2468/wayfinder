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

**Lazy certificates cause rare, long outages when many radios talk to one.** `wf-22cc/` on `claude/project-thread-2ax8ea` (the traffic of `key-cache/run.py` on `agent/security/key-cache-measurements`), against `main` at `d24e56ee`. 30 radios with at most 8 neighbours each on the grid, 60 s, every radio with the same number of slots. Delivery, mean and worst run:

| layout | certificates | key slots | seeds | to a random radio | to one common radio |
| --- | --- | --- | --- | --- | --- |
| grid | full | 16 | 6 | 100.0% (99.9%) | 99.9% (99.5%) |
| grid | lazy | 64 | 6 | 99.7% (99.2%) | 99.9% (99.7%) |
| grid | lazy | 16 | 75 | 97.5% (92.3%) | **94.8% (8.1%)** |
| grid | lazy | 8 | 10 | 92.7% (78.7%) | **85.4% (21.9%)** |
| dense | lazy | 16 | 50 | 98.1% (94.1%) | **96.2% (8.6%)** |

With 16 slots on the grid, 49 of the 75 runs lose under 1% to the common radio, 11 lose over 10%, and 2 lose over half. An earlier version of this bean gave 84 to 87%, from 6 seeds a row, which happened to include the worst runs.

**The cause, traced on one run (grid, seed 3).** The common radio's certificate is displaced from its neighbours' full caches. Its adverts carry only a fingerprint, so nobody can verify or pass them on. A neighbour may ask for the certificate twice in a burst and then once per 30 s, and an advert carries the full one only every 8th time (`CERT_BEACON_EVERY`). Each of those can be lost to an ordinary collision, and nothing repeats it soon.

**With more neighbours in use than slots it should be worse. Read in the code, not simulated.** Every slot is then held, so `cache_neighbor` refuses the key (`RefusedFull`, `libs/wayfinder/src/auth/pairwise.rs`) and `ingest_cert_reply` drops the certificate it asked for (`auth/distribution.rs`). `verify_ogm` then answers `NeedCert` to every fingerprint advert, so the radio loses most of that originator's adverts, and probably its route. With full certificates it loses only the key. An insider with one certificate per slot could therefore keep newcomers out of the routes, not only out of the key cache.

**Tried, no gain.** A request that is accepted makes the originator put its full certificate on its next adverts (`owe-full-cert.patch`). Change in delivery to the common radio on the grid with 16 slots, paired by seed:

| full adverts per request | seeds | change, points | bytes sent |
| --- | --- | --- | --- |
| 1 | 75 | +1.1 ± 2.1 | +2% |
| 3 | 35 | +1.7 ± 2.3 | +19% |
| 8 | 25 | +4.7 ± 3.3 | +53% |

None is clearly above noise (± is one standard error), and the third costs nearly as much as full certificates (+69%). Not tried: keeping direct neighbours' certificates ahead of distant ones when one must go, which looks more promising.

**Until it is fixed,** leave lazy certificates off on any mesh with more radios than key slots (16 on nRF and ESP boards, 8 on STM32).

**Not measured:** LoRa, moving radios and real boards. The simulated radios also had 16 slots for open certificate requests, where nRF and ESP boards have 4 and STM32 boards 2, so a board may do worse.
