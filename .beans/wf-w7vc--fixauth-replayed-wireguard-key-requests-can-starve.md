---
# wf-w7vc
title: 'fix(auth): replayed wireguard key requests can starve a rebooted member'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T15:07:05Z
updated_at: 2027-01-01T15:07:05Z
---

Design 70 §6 gives a node one KeyAns budget for all members: one per tracked member, refilling one a minute on radio links. A KeyReq carries no freshness, so an outsider who recorded one member's request can replay it: every 10 s it takes a token until the budget is empty, then takes each refill. A member that rebooted (the receiver still holds its key, so the receiver never asks) then goes unanswered while the replay continues, and cannot build a session. Found while implementing wf-70hk (libs/wayfinder-auth/src/wg_swap.rs), by reading the code, not by a test. Options: a budget per member (more airtime: N a minute), or freshness in the request.
