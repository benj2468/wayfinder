---
# wf-3vay
title: 'feat(auth): ask a neighbour whether it really gave a route up (design 73 step 2)'
status: completed
type: feature
priority: normal
tags:
    - agent::security
created_at: 2026-12-30T07:36:00Z
updated_at: 2027-01-01T04:53:21Z
blocked_by:
    - wf-rjwp
---

Step 2 of design 73 (`docs/design/73-mark-a-route-given-up.md` §4), after step 1 (wf-rjwp).

A radio with no key can send the destination's advert as if an honest neighbour had given the route up. A node that refuses its next hop then keeps using it: 42% is delivered (`attack_wormhole_forges_a_route_given_up`, GAP). Ask that neighbour directly, under the pairwise tag. A stand-in for an answer after 50 ms, with adverts 2 s apart, brought delivery to 95%. With the default adverts (up to 32 s) it was 96% for an answer after 290 ms (LoRa at SF7) and 74% after 6.6 s (SF12). Nothing was built, so this is a hypothesis until the red-team case is run.

Done when that red-team case, with the forger writing the mark, is HELD. It must also hold when the forger writes status 1 at TQ 0 instead of the mark.

## Summary of Changes

Built design 73 step 2 (§4, as built in §10.2). A node on an authenticated mesh that holds a refused path to a destination asks a proven neighbour, under the pairwise tag, before it believes a copy from it that says the route was given up (a mark, or status 1 at TQ 0). The neighbour vouches only if it passed the route on in good order through a next hop that is fine and is not the asker.

- Asking and believing: `BatmanEngine::ask_before_believing`, called from `handle_ogm` after each path update (`libs/batman/src/engine.rs`); `take_route_question`, `note_route_vouch` and `vouches` in the same file.
- Frames: `libs/wayfinder/src/auth/route_vouch.rs`; answered or credited in `CentralRouter::handle_route_query` (`libs/wayfinder/src/lib.rs`), sent from `CentralRouter::poll_route_question`, which `poll_due_challenges` (`libs/wayfinder-driver-core/src/lib.rs`) calls. Every shell reaches it: the tick driver and `poll_due_all` call `poll_due_challenges`, and `next_challenge_after` is zero while a question waits.
- Tagged like the rest of the point-to-point types (`required_proof`).
- `attack_wormhole_forges_a_route_given_up` is HELD, as is the new `attack_wormhole_forges_a_route_that_says_nothing`: 94-96% delivered on seeds 0-9, 40-45% with the question switched off.
- Not run on a board (none until 2027-01-02). The WL55 and STM32F411 images build here (the others are left to CI). The WL55 grows 2,644 B of flash.

