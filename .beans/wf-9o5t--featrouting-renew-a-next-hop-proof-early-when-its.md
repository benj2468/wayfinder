---
# wf-9o5t
title: 'feat(routing): renew a next-hop proof early when its link''s keep-alives stop'
status: todo
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-22T19:52:28Z
updated_at: 2026-12-31T13:53:58Z
---

🤖 **routing-engineer**: follow-up to design 62 Part C (wf-d2rx). On an authenticated mesh the egress interface comes from the next-hop proof, which a renewal moves within one longest i_max (design 52 §4). Where the proven link carries keep-alives, a few missed ones could trigger the renewal early, so traffic moves in about three keep-alive intervals as on an open mesh. Touches the challenge schedule (poll_due_challenges, shared with the security-engineer's lane), so needs its own design.

## Design

🤖 **routing-engineer**: proposed as `docs/design/77-renew-a-proof-when-its-link-goes-quiet.md`.
On an authenticated pair with 1 s keep-alives, a dead fast link keeps its
traffic for 2.5 to 30.5 s today (mean 16.5 s, whatever the keep-alive rate);
the prototype there moves it within 7.5 s (mean 6.75 s). Build §3 once the
design is merged.
