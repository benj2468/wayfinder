---
# wf-3vay
title: 'feat(auth): ask a neighbour whether it really gave a route up (design 73 step 2)'
status: todo
type: feature
priority: normal
tags:
    - area::auth
    - type::security
created_at: 2026-12-30T07:36:00Z
updated_at: 2026-12-30T07:36:00Z
blocked_by:
    - wf-rjwp
---

Step 2 of design 73 (`docs/design/73-mark-a-route-given-up.md` §4), after step 1 (wf-rjwp).

A radio with no key can send the destination's advert as if an honest neighbour had given the route up. A node that refuses its next hop then keeps using it: 42% is delivered (`attack_wormhole_forges_a_route_given_up`, GAP). Ask that neighbour directly, under the pairwise tag. A stand-in for the answer brought delivery to 95%.

Done when that red-team case, with the forger writing the mark, is HELD.
