---
# wf-h7sq
title: 'feat(tap): do not repeat the mac addresses in a sealed frame'
status: in-progress
type: feature
priority: normal
tags:
    - effort::M
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T16:09:11Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §4. Both ends of a sealed frame are known: the destination from the mesh header, the source from the session. Leaving out the two MACs saves 12 bytes a frame, so sealing costs 22 instead of 34. Both ends must have it, so do it before release. It also means the MACs can no longer be rewritten in transit, which today only design 70 §3.2's receive check stops.

Done when every message type survives the round trip and the parser has a fuzz target.
