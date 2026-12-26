---
# wf-rjwp
title: 'fix(routing): a route given up and a very poor short one both read tq 0'
status: todo
type: bug
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-26T23:25:29Z
updated_at: 2026-12-26T23:25:29Z
---

Part of what design 36 §11.2 leaves open.

A node whose next hop is dead or refused offers its route at TQ 0. The hop penalty and a poor link's quality can bring a good route to 0 as well. `BatmanEngine::offered_as_last_resort` (`libs/batman/src/engine.rs`) tells the two apart by the hops an advert has come, so 26 hops or more are read rightly. A shorter route with a very poor link is not: its quality, out of 255, is under 10 for each hop behind it.

**What is lost:** a node then keeps a refused neighbour instead of moving to the honest route. In the red-team chain (4 hops, no data carried, quality 20 on the furthest link) the wormhole keeps the route and 0.3% is delivered.

**Fix:** say on the wire that a route is offered as a last resort, for example with a bit in the advert's `flags`, instead of guessing from TQ and TTL. It is a wire change, so it needs a design. The bit would be unsigned, as the TQ is.
