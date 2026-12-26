---
# wf-22cc
title: 'fix(auth): a small key cache cannot serve far nodes'' tracked traffic or lazy certificates'
status: completed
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

🤖 **Measured, in simulation, before the fix.**

**Tracked traffic cannot be hit on any node we ship.** No board profile sets `tracked_dests` or `reporting_sources`, so both are 0 (`libs/interfaces/src/lib.rs:122`), and `wayfinder-tap` holds 1,024 keys. This is from reading the code. What is left is lazy certificates.

**Lazy certificates cause rare, long outages when many radios talk to one.** `wf-22cc/` on `claude/project-thread-2ax8ea` (the traffic of `key-cache/run.py` on `agent/security/key-cache-measurements`), against `main` at `d24e56ee`. 30 radios with at most 8 neighbours each on the grid, 60 s, every radio with the same number of slots. Delivery, mean and worst run:

| layout | certificates | key slots | seeds | to a random radio | to one common radio |
| --- | --- | --- | --- | --- | --- |
| grid | full | 16 | 6 | 100.0% (99.9%) | 99.9% (99.5%) |
| grid | lazy | 64 | 20 | 99.8% (98.3%) | 98.6% (78.6%) |
| grid | lazy | 16 | 75 | 97.5% (92.3%) | **94.8% (8.1%)** |
| grid | lazy | 8 | 40 | 95.1% (78.7%) | **90.8% (21.9%)** |
| dense | lazy | 16 | 50 | 98.1% (94.1%) | **96.2% (8.6%)** |

With 16 slots on the grid, 49 of the 75 runs lose under 1% to the common radio, 11 lose over 10%, and 2 lose over half.

**The cause, traced on one run (grid, seed 3).** The common radio's certificate is displaced from its neighbours' full caches. Its adverts carry only a fingerprint, so nobody can verify or pass them on. A neighbour may ask for the certificate twice in a burst and then once per 30 s, and an advert carries the full one only every 8th time (`CERT_BEACON_EVERY`). Each of those can be lost to an ordinary collision, and nothing repeats it soon.

**A second cause, with room for every key (grid, seed 59, 64 slots).** Nothing is displaced, but 14 of the 29 radios do not hold the common radio's certificate through the whole outage, and it delivers 78.6%.

**With more neighbours in use than slots.** This paragraph is read in the code; the summary below has the measurement. Every slot is then held, so `cache_neighbor` refuses the key (`RefusedFull`, `libs/wayfinder/src/auth/pairwise.rs`) and `ingest_cert_reply` drops the certificate it asked for (`auth/distribution.rs`). `verify_ogm` then answers `NeedCert` to every fingerprint advert, so the radio loses most of that originator's adverts, and probably its route. With full certificates it loses only the key. An insider with one certificate per slot could therefore keep newcomers out of the routes, not only out of the key cache.

**Fixes that did not work.** Changes in delivery to the common radio are paired by seed, grid, 16 slots (± is one standard error):

- One, three or eight full adverts per accepted request: +1.1 ± 2.1 points (75 seeds), +1.7 ± 2.3 (35) and +4.7 ± 3.3 (25).
- One full advert per request, and distant nodes' certificates displaced before direct neighbours': +1.3 ± 2.2 (75 seeds). With 8 slots it gained 7.2 ± 2.6 (40 seeds), at no airtime, but outages stayed.
- Full certificates while a node's own cache is full, and nothing else: no outages where all nodes have 16 slots, but worse than nothing for one large node among them (87.0% against 96.3%, 40 seeds). The boards' certificates then push its own out: in the worst run 4 of 29 boards hold it on average, against 16 without the rule.

## Summary of Changes

- **While its own key cache is full, a node sends its certificate in full on every advert** (`augment_ogm_lazy`, `libs/wayfinder/src/auth/ogm.rs:92`). There is then no room in the mesh for what lazy certificates rely on.
- **After accepting a certificate request, it does so for its next 8 adverts** (`announce_after_request`, `libs/wayfinder/src/auth/ogm.rs:123`, called from `verify_cert_request`, `libs/wayfinder/src/auth/distribution.rs:274`). This covers a node with room for everybody among nodes without, such as a Linux gateway among boards.
- Design 39 §4.3 has the reasons, the measurements and what an attacker can force.

With both, 16 slots deliver 100.0% (worst 99.4%) to the common radio on the grid over 75 seeds, and 8 slots 99.4% (88.8%) over 40. On the dense layout it is 99.1% (71.7%), against 98.9% (86.4%) with full certificates, 50 seeds each. The one 64-slot run that failed now delivers 99.9%. The price is airtime: about what full certificates cost once the mesh outgrows the key slots, and 13% more in a mesh that fits, in its first minutes.

**More neighbours in use than slots: closed to the level of full certificates where every board is small, or all but the common radio.** 24 radios in range of each other with 8 slots, 8 seeds, thousands of refused keys a run: 91.3% before, 97.2% after, 96.8% with full certificates. With 64 slots on the common radio only: 96.7%, 100.0% and 98.3%. The opposite mix is not closed: one board with 8 slots among radios with room keeps losing its routes to some of them, and full certificates do not. That is filed as wf-mxdr, along with what it could give an insider who fills a board's slots. No insider was simulated.

**The outages left are routing loops, filed as wf-f4yk.** All three traced ones with this fix (dense seed 32, grid seed 4 with 8 slots, all-in-range seed 2) had a loop, and one with full certificates did too.

**Tracked traffic (design 46) is not changed.** No node we ship can be hit by that half, as above. Reopen it if a board profile ever sets `tracked_dests` or `reporting_sources`.

**Not measured:** LoRa, moving radios and real boards. The simulated radios also had 16 slots for open certificate requests, where nRF and ESP boards have 4 and STM32 boards 2.
