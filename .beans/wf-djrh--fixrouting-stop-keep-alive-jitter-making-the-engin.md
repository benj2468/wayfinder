---
# wf-djrh
title: 'fix(routing): stop keep-alive jitter making the engine drop a live neighbour after one lost keep-alive'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-22T19:57:44Z
updated_at: 2026-12-22T19:57:44Z
---

BatmanEngine::keepalive_missed budgets MAX_MISSED_KEEPALIVES × the peak-held keep-alive gap (engine.rs:753). The keep-alive timer fires uniformly in [I/2, I) (trickle.rs:94,109), so the held peak can sit near I/2 after a run of short draws: at I = 5 s, gaps 3.0, 3.2, 3.1 s give a 9.6 s budget, and one lost keep-alive with two 4.9 s draws leaves 9.8 s of silence, so effective_tq zeroes a live neighbour's paths. Found by arithmetic while reviewing design 58 (§3.3), not yet reproduced: the fix starts with a wayfinder-test or engine unit test pinning those gaps. Design 58 budgets 2 × MAX_MISSED_KEEPALIVES × peak for the same reason; whether the engine should match is a routing-semantics change (design note or bug fix per the spec of tolerating missed keep-alives).
