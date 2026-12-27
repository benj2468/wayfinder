---
# wf-zhgu
title: 'feat(routing): read a frame''s traffic class and keep bulk off slow links'
status: todo
type: feature
priority: normal
tags:
    - area::routing
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T21:00:00Z
parent: wf-wa92
---

Step 1 of design 72 (§3.1, §3.2, §3.4). In `libs/wayfinder`: `TrafficClass` and the function that reads it from an outgoing mesh packet, the `tx_bulk` link feature (unset means "not on a `Slow` link"), the gate in `link_may_tx` and `handle_local`, bulk sent untracked, and a drop count for each class on each interface with its accessor. `plan_dispatch` in `libs/wayfinder-driver-core` passes the class to the gate.

A relayed `Bcast`, `CertReq` or `CertReply` is at most normal, whatever its mark, because `required_proof` asks nothing of it. The first tests include a forged broadcast marked EF and a forged `CertReq`, both normal at a relay.

Boards get this step only. Cross-compile, `just stack-budget`, quote flash and RAM for the WL55. `just bench-alloc` and `just bench-against main`, since every sent frame is classified.
