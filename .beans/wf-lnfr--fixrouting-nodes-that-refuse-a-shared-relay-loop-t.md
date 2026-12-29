---
# wf-lnfr
title: 'fix(routing): nodes that refuse a shared relay loop their data for up to a minute'
status: completed
type: bug
priority: high
tags:
    - area::routing
created_at: 2026-12-27T08:42:53Z
updated_at: 2026-12-27T14:41:00Z
---

Three or more nodes hear each other and share one relay. When it comes back from an outage, they can all refuse it at about the same time (design 36). Each still holds what the others offered while they used the relay, and those offers look like routes in good order. So they take each other's, and nearly every packet goes round until its TTL runs out. It ends with the next adverts, up to 32 s apart. After a 30 s outage `main` never did this before design 36. After a 60 s outage it does, for up to 20 s, and still does (8 runs of 24): that case is not covered here. Nor is the one where the nodes also hear the destination but cannot use it (wf-jcoh).

**What is lost** (three nodes, 5 frames/s each, relay down 30 s from 315 s and from 1,215 s, fastest advert 0.2 s, slowest 32 s): all data loops for 43 to 54 s after the second outage, in 10 seeds of 10. About 790 packets go round, some 50 hops each. Whether an outage does this depends on where in the advert schedule it starts: 4 starts in 12 did, for the routing-engineer.

**Pinned by** `a_refused_next_hop_does_not_yield_to_an_offer_that_may_lead_back` (`libs/batman/src/engine.rs`) and `test_nodes_that_refuse_their_relay_do_not_route_through_each_other` (`sim/tests/test_next_hop_delivery.py`).

## Summary of Changes

`BatmanEngine::select_path` (`libs/batman/src/engine.rs:223-252`) now leaves a refused next hop that still brings the newest number only for an offer of that number, and after the re-flood only for one that beats what this node advertised. Every shell reaches it through `next_hop` and `relay_next_hop`, so it holds on hosts and boards alike. Ben chose on 2026-12-27 to take it.

In 24 runs with 30 s outages at random times, three nodes no longer loop (11 runs did), and send 1.97 per packet, as `main` does. The cost: beside links that lose frames, a wormhole gets one to three points more of the traffic (design 36 §11.3, wf-7acx).
