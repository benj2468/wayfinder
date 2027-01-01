---
# wf-121
title: 'security(auth): next-hop proof is satisfied through an outsider wormhole'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2026-11-27T00:11:05Z
updated_at: 2026-12-31T13:53:57Z
blocked_by:
    - wf-0ovf
    - wf-rjwp
---

🤖 **ml-engineer**:

**Area: auth / routing.** The next-hop proof is satisfied through an outsider wormhole. Two radios with no keys, repeating frames verbatim between distant parts of an authenticated mesh, make a node four hops away look like a direct neighbour. The proof challenge is carried to the real node, which answers it.

Measured with `attack_wormhole_blackhole` in `sim/scenarios/red_team.py` (branch `agent/ml/wormhole`), seeds 0-9, identical on every seed:

| | next hop `field -> hq` | TQ | delivery |
|---|---|---|---|
| before | `r3` | 215 | 100% |
| wormhole open, data swallowed | `hq` | 245 | 0% (300 frames swallowed) |

The route moves within 0.8-0.9 s with no added delay (seeds 0-4), within 2.1 s at 200 ms of tunnel latency, and within 3.8 s at 500 ms. TQ stays at 245 while nothing is delivered, so no OGM-derived signal shows the attack.

Relay attacks are a known limit of challenge-response; closing this needs something else (distance bounding, a data-plane delivery signal as in roadmap 2.1, or accepting it as a stated limit). `docs/design/implemented/09-mesh-auth-gaps.md` does not record it yet. That is Ben's call, so no change is proposed here.

## GitHub discussion

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27. No agent lane covers this bug and no PR addresses it, so it is waiting on Ben. The fix spans `libs/wayfinder` auth and `libs/batman`. The security-engineer is the nearest role, but neither crate is in that lane. #122 adds the red-team case that measures this bug, and it is waiting for Ben. Ownership for all four unowned routing-core bugs is tracked in wf-128.

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27 (correction). This bug now belongs to the **security-engineer**: #129 gave them the router's `auth/`, which is where the next-hop proof lives. Any change to how the engine picks a next hop is the routing-engineer's half, and should be kept minimal or filed separately (see the security-engineer role file). Their log (#123) puts it after wf-127.

### crew-benj2468 — 2026-12-03

🤖 **principal-engineer**: sweep 2026-12-03. Design 36 (#187) merged today at 06:42Z, but the doc still says `Status: Proposed. Awaiting Ben's decision on §9 before any code`, and §9.1 to §9.3 have no recorded answer. This bug stays blocked in the security-engineer's lane until that is settled. Ben's answer is asked for in wf-208.

---

_Migrated from GitHub issue #121 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Unblocked (2026-12-20)

Design 36 is accepted with every recommendation in its §9 (Ben, on wf-208), so this no longer waits for a decision.

## Progress

- Design 36 §4.1-§4.2 (#476): each node counts what it sends each neighbour and
  what it accepts from it.
- Design 36 §4.3: the next-hop proof response reports the accepted count and the
  epoch it belongs to, under the pairwise tag. Nothing judges the report yet, so
  the wormhole is still open.
- Left: the check, the quarantine, the sole-path rule and the alarm (§4.4-§4.6,
  §6), with the false-positive measurements of §5.4 tests 13-16 that decide the
  floor. The alarm and the red-team verdict come with them.
- **The check must not land before wf-0ovf is done on every board** (the nRF
  DK and dongle and the ESP boards are left). An unseeded board can restart with
  the same epoch, so the check would judge its restarted count against the old
  baseline: an honest neighbour can be struck, or a round can pass unjudged. The
  check does not handle a repeated epoch itself, because the challenger cannot
  tell one from a continued count (design 36 §4.3).

- wf-0ovf and wf-bw8g are done, so the check is no longer blocked: every board seeds, and an unseeded node answers no challenge rather than repeat an epoch. A mesh still has to run seeded firmware on every node before any node runs the check.

- Design 36 §4.4-§4.6: a node now judges the delivery report in each next-hop
  proof. A neighbour that received under a quarter of the data sent to it is
  refused, for longer each time, and named in a `next_hop_not_delivering` alarm.
  A refused neighbour is used only where no other route is in good order.
  - The check is `OgmAuth::judge_delivery` (`libs/wayfinder/src/auth/delivery.rs`).
    Its one caller is `CentralRouter`'s handling of a proof response
    (`libs/wayfinder/src/lib.rs`), which every host and board shell goes through.
  - The refusal is `BatmanEngine::note_refused`, called from the same place.
  - Five red-team cases are HELD: one repeated member, many, a tunnel that
    withholds other nodes' adverts, one heard by two members (4, 8 and 16 hops),
    and one that overhears two members (4 and 6 hops). One beside honest links
    that lose a fifth of their frames is caught too, but keeps the route for
    longer than the case allows on 2 of seeds 0-9 (GAP, wf-7acx).

## Still open

A tunnel that only repeats frames and carries no data **still wins in two cases**:

- The honest way reads TQ 0 after fewer than 26 hops. One link of ordinary
  quality on a path of medium length is enough: 16 hops with a quality of 140 out
  of 255 on one link, 0.4% delivered (`attack_wormhole_beside_a_medium_path`,
  GAP).
- Both its radios hear relays of a path of about 8 hops or more. It then keeps
  part of the traffic: over 12 hops, with `r2` and `r8` heard, 35-60% is
  delivered (`attack_wormhole_joins_the_honest_way_twice`, GAP).

wf-rjwp has the fix for both, a mark on the wire. A tunnel that also forges adverts gets about half of the traffic the same
way (`attack_wormhole_forges_a_route_given_up`, GAP).

Update (wf-3vay, design 73 step 2): a tunnel that forges a route given up, by the mark or by status 1 at TQ 0, is now caught. Both red-team cases are HELD, 94-96% delivered. `attack_wormhole_joins_the_honest_way_twice` (GAP) and `attack_wormhole_beside_lossy_links` (GAP, wf-7acx) are what stays open here.

Not a defect to fix here: a tunnel that carries 30% of the data keeps the route
(`attack_wormhole_greyhole`), which is the stated limit of the design. All
measurements are in design 36 §11.
