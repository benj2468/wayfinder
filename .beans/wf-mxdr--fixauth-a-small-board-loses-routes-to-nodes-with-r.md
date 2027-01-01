---
# wf-mxdr
title: 'fix(auth): a small board loses routes to nodes with room when lazy certificates are on'
status: completed
type: bug
priority: low
tags:
    - agent::security
created_at: 2026-12-26T03:57:22Z
updated_at: 2027-01-01T15:03:56Z
---

🤖 **security-engineer**: left over from wf-22cc (#594). Simulation only. Lazy certificates are off by default, so no node is hit unless they are turned on.

**What happens.** One board with 8 key slots sits among 23 radios that have room for everybody. Its slots are all held by neighbours in use, so it refuses every other key (`RefusedFull`, `libs/wayfinder/src/auth/pairwise.rs`). Neither rule of #594 covers it: the others' caches never fill, so they send fingerprints, and one board may only ask twice and then once per 30 s, for all of them together. Each request buys 8 full adverts. Between those the board cannot verify the radio's adverts and loses its route to it.

24 radios in range of each other, 60 s, seeds 0-19. Every radio sends to the board, and the board to every radio, one packet every two seconds. Mean (worst run):

| certificates | board to the others | others to the board | runs where the board has no route to some radio for 20 s or more |
| --- | --- | --- | --- |
| lazy, before #594 | 98.3% (95.4%) | 98.8% (78.7%) | 7 of 20 |
| lazy, with #594 | 97.2% (92.8%) | 99.7% (93.3%) | 10 of 20 |
| full, the default | 100.0% (99.3%) | 98.9% (86.2%) | 0 of 20 |

In the worst run (seed 7) one radio has no route for almost the whole window. With full certificates the board never lacks a route: it refuses the key but still verifies the advert that carries the certificate.

**Security.** An insider with one certificate per slot could fill a board this way and keep newcomers out of its routes, where with full certificates it only keeps out their keys. That is read in the code, not simulated.

**Ideas, not tried.** Turn lazy certificates off in any mesh with a board that small. Or let a node whose slots are all held tell its neighbours to send full certificates, which needs a wire change and so a design.

**To repeat it:** `wf-22cc-hub/` on `agent/security/small-board-lazy-certs-measure` (not for merging).

## Summary of Changes

🤖 **security-engineer**: fixed by removing lazy certificate distribution, as
Ben decided in wf-xz06 (this PR is its first part). There is no
`lazy_cert_distribution` setting any more, in the config, the management API,
the CLI, the dashboard or a persisted settings file or board record, so no node
sends fingerprint OGMs by choice. Every OGM goes out through
`OgmAuth::augment_ogm` (`libs/wayfinder/src/lib.rs:3169`, in
`CentralRouter::poll`, which every host, board and sim shell drives), so a board
whose key slots are full still verifies each neighbour's advert from the
certificate it carries, as the "full, the default" row above measured.

One case is left where a fingerprint goes out in the certificate's place: over
BLE, on every second OGM while a revocation is owed and does not fit beside the
certificate. A full board misses those adverts and verifies the next one, so a
route is not lost for the 30 s of the table above.
