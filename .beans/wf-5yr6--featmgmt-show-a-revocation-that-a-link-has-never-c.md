---
# wf-5yr6
title: 'feat(mgmt): show a revocation that a link has never carried'
status: todo
type: feature
priority: normal
tags:
    - area::mgmt
    - type::security
created_at: 2026-12-25T21:37:45Z
updated_at: 2026-12-25T21:37:45Z
---

A node may hold a revocation that one of its links has no room for: with full certificates that is every BLE link, and with lazy ones a BLE link once 10 groups are joined (wf-anmm). Nodes behind that link keep accepting the revoked member, and the operator sees a healthy link.

`wayfinder-tap` warns about the first case at startup, and a board does not. Before design 45 the link refused such an advert whole, which at least raised its alarm.

**What to build.** Design 68 (PR 598) gives each node a row for every neighbour, saying whether its set of revocations agrees with this node's own. Report a neighbour that still differs after some time, as a gauge or an alarm. This goes with step 4 of design 68 §9, and needs step 3 first. Unlike a count of what was sent, it also shows a lost advert.

Asked for by the security-engineer in review of PR 585, which was closed in favour of design 68.
