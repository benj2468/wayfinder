---
# wf-ebnr
title: 'feat(alarms): raise RevokedPeer when a revoked node is still heard'
status: draft
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-24T02:00:57Z
updated_at: 2026-12-31T13:53:59Z
---

`AlarmKind::RevokedPeer` is defined, on the wire and named by the dashboards ("Revoked peer still talking"), but nothing raises it: on `main` (dca87e09) every use is a definition, a mapping, a label or a test. So an operator who revokes a node is never told that it is still transmitting. The landing page promised this alarm until its examples were corrected.

`TrafficFlood` has the same gap, tracked in wf-f1od.

The router already checks revocation on an OGM's certificate (`is_revoked` in `libs/wayfinder/src/auth/ogm.rs`), which is a natural place to look first. That module is the security-engineer's lane. To decide: what evidence proves the sender is the revoked node, since anyone in range can replay its public certificate, and an alarm an outsider can raise at will is noise. PR 525 dropped its flood detector for a similar reason.
