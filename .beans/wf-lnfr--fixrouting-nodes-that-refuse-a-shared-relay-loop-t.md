---
# wf-lnfr
title: 'fix(routing): nodes that refuse a shared relay loop their data for up to a minute'
status: todo
type: bug
priority: high
tags:
    - area::routing
created_at: 2026-12-27T08:42:53Z
updated_at: 2026-12-27T08:42:53Z
---

Three or more nodes hear each other and share one relay. When it comes back from an outage, they can all refuse it at about the same time (design 36). Each still holds what the others offered while they used the relay, and those offers look like routes in good order. So they take each other's, and nearly every packet goes round until its TTL runs out. It ends with the next adverts, up to 32 s apart. `main` before design 36 never does this.

**What is lost** (three nodes, 5 frames/s each, relay down 30 s from 315 s and from 1,215 s, fastest advert 0.2 s, slowest 32 s): all data loops for 43 to 54 s after the second outage, in 10 seeds of 10. About 790 packets go round, some 50 hops each. Whether an outage does this depends on where in the advert schedule it starts: 4 starts in 12 did, for the routing-engineer.

**Pinned by** `a_refused_next_hop_does_not_yield_to_an_offer_that_may_lead_back` (`libs/batman/src/engine.rs`) and `test_nodes_that_refuse_their_relay_do_not_route_through_each_other` (`sim/tests/test_next_hop_delivery.py`), both marked `known_bug`.

**A fix exists, and waits for Ben's decision** (design 36 §11.3). Commit `2d9c3452`, by the routing-engineer's rule: leave a refused next hop that still brings the newest number only for an offer of that number that beats what this node advertised. It ends the loop. Its cost is a wormhole beside links that lose 20%: the tunnel holds the route 7.2% of the time instead of 6.4%, and where two members hear it, 32.0% is delivered instead of 32.9%.

To take it: revert `ff80c426`, delete the two markers, and complete this bean.
