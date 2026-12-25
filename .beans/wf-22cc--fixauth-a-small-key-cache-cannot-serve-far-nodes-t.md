---
# wf-22cc
title: 'fix(auth): a small key cache cannot serve far nodes'' tracked traffic or lazy certificates'
status: scrapped
type: bug
priority: low
tags:
    - area::auth
created_at: 2026-12-25T01:15:38Z
updated_at: 2026-12-25T22:45:00Z
---

🤖 Left over from wf-k3y5, which keeps the keys of neighbours in use. By reading the code; not measured.

A key for a node several hops away is never held (`hold_key`, `libs/wayfinder/src/auth/pairwise.rs`), so on a node that hears more originators than it has key slots it is displaced and comes back with that originator's next advert. Two features need such keys:

- **Tracked traffic (design 46).** Without the key a frame goes untagged and reads as lost. Holding on a verified end-to-end tag is not safe as it stands: a recorded frame's tag verifies again, and only the receiver's ledger refuses it.
- **`lazy_cert_distribution`** (off by default). A node needs every originator's certificate to verify its adverts, so a full cache keeps asking for them.

Before wf-k3y5 the first originators cached kept their slots for good and the rest shared one.

## Reasons for Scrapping

🤖 Proposed for Ben to decide. Merging the pull request accepts it.

**The bug.** A node that hears more radios than it has key slots (16 on nRF and ESP boards, 8 on STM32) keeps losing the keys of far ones. Two features need those keys.

**Tracked traffic: it cannot happen on any node we ship.** Only the boards have so few slots, and none of them tracks traffic or sends delivery reports: no board profile sets `tracked_dests` or `reporting_sources`, so both are 0 (`libs/interfaces/src/lib.rs:122`). `wayfinder-tap` does both, and holds 1,024 keys. This is from reading the code.

**Lazy certificates: a small loss.** This was unmeasured until now. Simulated on `main` at `d24e56ee`, on a jittered grid with at most 8 neighbours each, every radio with the same number of slots, 1 packet a second on two streams from each radio. Delivery from 60 to 90 s, mean and worst run:

| radios | runs | key slots | full certificates (default) | lazy certificates |
| --- | --- | --- | --- | --- |
| 30 | 10 | 64 | not run | 100.0% (99.9%) |
| 30 | 10 | 16 | 99.9% (99.8%) | 97.6% (95.3%) |
| 30 | 10 | 8 | 98.1% (93.3%) | 97.3% (91.8%) |
| 60 | 6 | 16 | 98.9% (97.7%) | 97.1% (93.4%) |
| 60 | 6 | 8 | 78.7% (72.1%) | 91.1% (77.6%) |

So with 30 radios it costs about 2 to 3 points against having room for every key. In exchange, lazy certificates cut the bytes sent by 44% with 16 slots (6 runs). The setting is off by default. The simulated radios had room for every route. An STM32 board has 16 route slots, which 60 radios overfill as well.

**What was tried.** Nothing for this half. More slots cost board memory.

**Not measured.** LoRa, where asking for a certificate again costs the most airtime, moving radios, and real boards.

**Reopen if** lazy certificates become the default, if a board starts tracking traffic, or if someone runs lazy certificates on LoRa with more radios than key slots.

**To repeat it:** `wf-k3y5/` on `claude/project-thread-2ax8ea` (`e6827930`). `build.sh 16 NAME`, then `run.py WHEEL SEED 30`. For the lazy half, set `lazy_cert_distribution` to `true` in the router's constructor (`libs/wayfinder/src/lib.rs:939`) before building.

**Tests.** No `known_bug` test names this bean.
