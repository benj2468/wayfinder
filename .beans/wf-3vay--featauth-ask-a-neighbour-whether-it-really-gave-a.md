---
# wf-3vay
title: 'feat(auth): ask a neighbour whether it really gave a route up (design 73 step 2)'
status: draft
type: feature
priority: normal
created_at: 2026-12-30T07:36:00Z
updated_at: 2027-01-01T00:00:00Z
blocked_by:
    - wf-rjwp
---

Step 2 of design 73 (`docs/design/73-mark-a-route-given-up.md` §4), after step 1 (wf-rjwp).

A radio with no key can send the destination's advert as if an honest neighbour had given the route up. A node that refuses its next hop then keeps using it: 42% is delivered (`attack_wormhole_forges_a_route_given_up`, GAP). Ask that neighbour directly, under the pairwise tag. A stand-in for an answer after 50 ms, with adverts 2 s apart, brought delivery to 95%. With the default adverts (up to 32 s) it was 96% for an answer after 290 ms (LoRa at SF7) and 74% after 6.6 s (SF12). Nothing was built, so this is a hypothesis until the red-team case is run.

Done when that red-team case, with the forger writing the mark, is HELD. It must also hold when the forger writes status 1 at TQ 0 instead of the mark.

**Deferred (2027-01-01).** Design 73 §9 decision 3: #726 built this and was not merged. Before it is taken up again, compare it with authenticating the relay hop in the advert. The untagged draft keeps it out of the security role's queue.
