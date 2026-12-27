---
# wf-djrh
title: 'fix(routing): stop keep-alive jitter making the engine drop a live neighbour after one lost keep-alive'
status: scrapped
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-22T19:57:44Z
updated_at: 2026-12-24T04:00:00Z
---

BatmanEngine::keepalive_missed budgets MAX_MISSED_KEEPALIVES × the peak-held keep-alive gap (engine.rs:753). The keep-alive timer fires uniformly in [I/2, I) (trickle.rs:94,109), so the held peak can sit near I/2 after a run of short draws: at I = 5 s, gaps 3.0, 3.2, 3.1 s give a 9.6 s budget, and one lost keep-alive with two 4.9 s draws leaves 9.8 s of silence, so effective_tq zeroes a live neighbour's paths. Found by arithmetic while reviewing design 58 (§3.3), not yet reproduced: the fix starts with a wayfinder-test or engine unit test pinning those gaps. Design 58 budgets 2 × MAX_MISSED_KEEPALIVES × peak for the same reason; whether the engine should match is a routing-semantics change (design note or bug fix per the spec of tolerating missed keep-alives).

## Measured (2026-12-23, design 62 §4): recommend won't fix

Doubling the budget to `2 × MAX_MISSED_KEEPALIVES × peak` was prototyped in the simulator. A mature relay dies on clean links with 5 s keep-alives, 200 runs: the median time to restore delivery goes from 10.6 s to 21.8 s, and delivery over the next 120 s falls by 6.8 points (±0.6). A false alarm only reorders paths and heals at the next keep-alive.

Merging design 62 accepts its decision 4, which declines this bug. The PR that builds Part A then scraps this bean. If the design is not accepted, this stays open.

## Reasons for Scrapping

Design 62 (merged in PR #519) accepted decision 4: won't fix, by the measurement above.
