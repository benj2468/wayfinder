---
# wf-rjwp
title: 'fix(routing): a route given up and a very poor short one both read tq 0'
status: completed
type: bug
priority: normal
tags:
    - agent::routing
created_at: 2026-12-26T23:25:29Z
updated_at: 2026-12-31T15:05:53Z
---

Part of what design 36 §11.2 leaves open.

A node whose next hop is dead or refused offers its route at TQ 0. The hop penalty and a poor link's quality can bring a good route to 0 as well. `BatmanEngine::offered_as_last_resort` (`libs/batman/src/engine.rs`) tells the two apart by the hops an advert has come, so 26 hops or more are read rightly. A shorter route is not if one link's quality, out of 255, is under 10 for each hop behind it.

**What is lost:** a node keeps a refused neighbour instead of moving to the honest route, so a wormhole that carries no data keeps the traffic. No link here loses anything, 10 seeds:

| honest path | quality of the link furthest away | delivered |
|---|---|---|
| 10 hops | 120 | 94-96% |
| 10 hops | 80 | 0.3% |
| 16 hops | 160 | 92-96% |
| 16 hops | 140 | 0.4% |
| 22 hops | 220 | 94-96% |
| 22 hops | 200 | 0.3% |

An outsider can also forge it: `hq`'s genuine advert, sent as if from the honest neighbour at TQ 0, gets the wormhole 53-62% of the time, and 38-48% is delivered.

**Honest relays also say it wrongly.** Where both of a wormhole's radios hear relays of a path of 8 hops or more, those relays route over it until they catch it, then tell each other at TQ 0 that the way was given up. Nothing is forged and no link is poor. Over 12 hops, with `r2` and `r8` heard, 35-60% is delivered. Of 90 shapes drawn at random, 31 still deliver under 80% at the end of 300 s (design 36 §11.2). Ranking a refused neighbour behind these offers closes it (2 of 90) and brings back honest loops: 5.5 sends per packet instead of 2.2 for three nodes that share a relay.

All three are GAP in `sim/scenarios/red_team.py`: `attack_wormhole_beside_a_medium_path`, `attack_wormhole_forges_a_route_given_up` and `attack_wormhole_joins_the_honest_way_twice`.

**Fix:** say on the wire that a route is offered as a last resort, instead of guessing from TQ and TTL. It is a wire change, so it needs a design. Options to weigh there:

- A bit in the advert's `flags`. Plain, but unsigned, as the TQ is. It closes the first case and not the forged one. For the case of the relays, the mark must also say *who* gave up, or which next hop was refused, so that a node can tell its own refusal coming back from another's. Not tested.
- A low TTL on such an offer, say 16, which needs no new field. Real paths up to 34 hops then stay above it. The cost: nodes more than 16 hops behind a refused link lose the route. Also unsigned. Not tested.
- Either one, covered by a tag from the neighbour that sends it, which is what the forged case needs.

## Design (2026-12-30)

Design 73 (`docs/design/73-mark-a-route-given-up.md`) proposes the mark, in the status byte (the header's `version`) of the `RouteVia` record, formerly `PrevSender`, so it costs no bytes. Step 1 is this bean: the 16-hop case goes from 0.5% to 95% delivered in a trial. The forged case needs step 2 as well, wf-3vay. The case where both radios hear relays improves (69% to 79% over 12 hops) and stays open in wf-121. A path gains only when every relay on it runs the new firmware (§3.5). The review found four loops in the first rules, and the author a fifth; §10 lists them as the first tests.

Build it after #643, which rewrites the same functions.

## Summary of Changes

Design 73 step 1, PR #704. The `PrevSender` record is renamed `RouteVia`. Its
header's `version` is now the route status: 1 unsaid, 2 in good order, `0x80`
plus seven bits of the node that gave the route up (`route_status` and
`stamp_route_via`, `libs/batman/src/wire.rs:373` and :477). A relay writes it
by §3.2's rules (`status_to_send`, `libs/batman/src/engine.rs:531`, called at
:2835 for a re-flood and :3013 as a held one leaves). A receiver ranks by it
where a path to the destination is refused or marked (`rank`, :469;
`given_up`, :514; `may_follow`, :524), and compares offers with the status it
sent after a re-flood (`select_path`; `advertised_status`, :3061). Every node
runs it: `CentralRouter` calls `handle_rx` at `libs/wayfinder/src/lib.rs:2371`, and `refresh_reflood` and `note_reflooded` at
:1092 and :1097 as a held re-flood leaves.

What it does, on this branch, in `sim/scenarios/red_team.py`:
`attack_wormhole_beside_a_medium_path` (16 hops, last link 140) is `HELD`:
94% to 97% delivered over seeds 0 to 9, mean 95.7%, the tunnel holding the
route 3% to 5% of the time (0.5% delivered before). The forger now writes the
mark, and the forged case stays `GAP` at 40% to 45% (seeds 0 to 3) until step 2,
wf-3vay. The case where both radios hear relays delivers 64% to 82% (seeds 0 to
2) and stays open in wf-121. Loop counts as built are in design 73 §10.1; case 3
(short, old relays, loss) closes more rings of one number than `main`, 160
against 144 in 100,000, which is wf-tjx8. The dissector and proto comment are
wf-v17i.
