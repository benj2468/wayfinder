---
# wf-69ls
title: 'fix(routing): on an authenticated mesh a link that accepts no data still proves a route into its node'
status: completed
type: bug
priority: low
tags:
    - area::routing
    - area::auth
created_at: 2026-12-30T16:00:35Z
updated_at: 2026-12-30T17:54:11Z
---

🤖 **routing-engineer**: found while answering review on #667 (wf-a4z6).

On an open mesh, a link with `rx_data` off now sends neither re-floods nor `OgmEcho`es, so a neighbour there never verifies it (design 30) and reaches this node another way. An authenticated mesh does not read echoes: the next-hop proof (`NextHopChallenge`/`NextHopResponse`) is answered on the link regardless of `rx_data`, so the neighbour routes to this node over it and the data is dropped.

Reproduced with #667's fixture (`a_partial_link_beside_a_relay` with `rx_data: false`), auth on all four nodes, six 40 s rounds: `origin`'s next hop to `front` is `front`, and 0 of 1 packets arrive; `origin` to `station` goes through `relay` and arrives.

A fix likely withholds the challenge answer on such a link. The challenge handling is in `libs/wayfinder/src/auth/` (security-engineer's), so it may need them.

## Summary of Changes

A node no longer answers a next-hop challenge on a link with `rx_data` off, so
on an authenticated mesh a neighbour does not prove a route into it there and
takes the relay instead. The response now rides the receive gate
(`CentralRouter::link_may_tx`, `libs/wayfinder/src/lib.rs`), and
`handle_next_hop_proof` reads that gate before answering, because the answer
goes out pinned and dispatch never re-gated it. That also means the old
`tx_data` gate on the response never applied; it is dropped, so a link that
only sends no data still answers, as it did in practice. Every target runs this
through `CentralRouter::handle_frame`.
