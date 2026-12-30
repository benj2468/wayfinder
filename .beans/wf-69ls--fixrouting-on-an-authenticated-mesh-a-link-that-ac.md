---
# wf-69ls
title: 'fix(routing): on an authenticated mesh a link that accepts no data still proves a route into its node'
status: todo
type: bug
priority: low
tags:
    - area::routing
    - area::auth
created_at: 2026-12-30T16:00:35Z
updated_at: 2026-12-30T16:00:35Z
---

🤖 **routing-engineer**: found while answering review on #667 (wf-a4z6).

On an open mesh, a link with `rx_data` off now sends neither re-floods nor `OgmEcho`es, so a neighbour there never verifies it (design 30) and reaches this node another way. An authenticated mesh does not read echoes: the next-hop proof (`NextHopChallenge`/`NextHopResponse`) is answered on the link regardless of `rx_data`, so the neighbour routes to this node over it and the data is dropped.

Reproduced with #667's fixture (`a_partial_link_beside_a_relay` with `rx_data: false`), auth on all four nodes, six 40 s rounds: `origin`'s next hop to `front` is `front`, and 0 of 1 packets arrive; `origin` to `station` goes through `relay` and arrives.

A fix likely withholds the challenge answer on such a link. The challenge handling is in `libs/wayfinder/src/auth/` (security-engineer's), so it may need them.
