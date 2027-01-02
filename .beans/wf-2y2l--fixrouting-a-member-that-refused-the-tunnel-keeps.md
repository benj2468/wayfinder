---
# wf-2y2l
title: 'fix(routing): a member that refused the tunnel keeps it as a last resort while the honest way follows it back'
status: draft
type: bug
priority: normal
tags:
    - agent::routing
    - needs-design
created_at: 2027-01-02T07:42:05Z
updated_at: 2027-01-02T09:00:00Z
---

🤖 **security-engineer**:

What is left of wf-121 after design 73 step 1. `attack_wormhole_joins_the_honest_way_twice` (`sim/scenarios/red_team.py`) is still `GAP` at 04803c72: 82%, 67% and 64% delivered on seeds 0 to 2, the tunnel holding `field -> hq` 9%, 25% and 27% of the time. It is caught in the end (99.6% to 100% in the last quarter), so the loss is how long each catch takes.

**This is not the router disagreeing with its design.** The behaviour below is what design 73 §3.4 and `rank`'s doc comment (`libs/batman/src/engine.rs:436-455`) ask for: a refused neighbour that is alive ranks before a path another node offers as a last resort, because taking that path may close a loop. Changing it changes routing semantics, so it needs a design first. Draft for that reason.

## How it was traced

Seed 2, every 0.25 s from the wormhole opening: `next_hop(n, "hq")` for `field` and `r8` to `r11`, and, through a throwaway `wayfinder-py` accessor (not committed), both halves of the refusal for each tunnel hop and honest neighbour of `field` and `r8`: `OgmAuth::is_quarantined` (the delivery check) and the engine's `refused` flag (`note_refused`, what `rank` reads). The two agreed at every step except the 0.25 s to 1 s between a refusal lapsing in auth and the next proof telling the engine. Then every data packet lost was put in one class by the state at the step it was sent in. Seeds 0 and 1 were run the same way for the totals.

## What the trace shows (seed 2)

- **`field`'s refusal of `hq` never lapses.** It starts at 5 s and holds to 300 s. So `field`'s returns to `hq` (15.75 s, 39.75 s, 44 s, 84.75 s, 128 s, 168 s) are all onto a hop it is refusing at that moment, not onto one whose refusal ran out.
- **What lapses is the other refusals, on design 36's doubling schedule:** `field`'s of `r2` (ends 26.25 s, 69.25 s, 151.25 s) and `r8`'s of `hq` (31.25 s, 124.25 s) and of `r2` (35.25 s). Each is caught again 1.5 to 2.5 s later. That is by design, and it is the auth-side loss below.
- **Each cycle starts at `r8`.** At 15.25 s `r8` has refused both tunnel hops; at 15.75 s it takes `hq` over the honest `r7`, and in the same step `field` leaves the working honest way (`field>r11`, since 7.75 s) for the refused `hq`. `r9` to `r11` turn towards `field` from 17.25 s. The later onsets follow `r8`'s refusal changing the same way (new refusals at 42.5 s, 84.5 s, 166.25 s; re-refusals after a lapse at 38.75 s, 126.75 s), each within 0.25 to 1.75 s.
- `field` then stays on the refused `hq` for about 10 s a cycle while `r8` to `r11` route back through it, and `field` holds no path through `r11` for most of 24 s to 35 s. When `r11` offers one (26.5 s) it is at TQ 0.

**Lost data by cause**, share of all packets sent over 300 s:

| seed | delivered | kept a refused tunnel hop (`field` or `r8`): selection | tunnel hop not yet, or no longer, refused: auth, by design |
|---|---|---|---|
| 0 | 81.7% | 10.3% | 7.8% |
| 1 | 67.3% | 23.1% | 9.3% |
| 2 | 63.9% | 25.8% | 9.8% |

Under 0.5% more is a short loop or no route. In the last quarter the selection share is 0.0% on all three.

**Selection alone is what keeps the case `GAP`.** With its share delivered, seeds 0 to 2 would read 92%, 90% and 90% over the run and 99.6% to 99.7% in the last quarter, over `_caught_everywhere`'s 85%. The auth-side share (catch, lapse, re-catch) does not need to change for `HELD`.

## Not read, and what is inferred

Why `r8` takes a refused `hq` over `r7`, and `field` a refused `hq` over `r11`, was not read, because the sim does not expose a path's route status. Three candidates, all consistent with the trace; whoever takes this should tell them apart first, which needs a route-status accessor in `wayfinder-py` (the ml-engineer's lane):

1. `r8`: the tunnel brings `hq`'s numbers first, and a refused next hop that brings the newest number any usable neighbour has holds the route (`best_ranked`'s `holds`, design 36 §11.1), so `r7`'s later copy of the same number does not displace it.
2. `field`: once `r8` routes into the tunnel, the honest path through `r11` reaches `field` marked given up or at TQ 0, which `rank` puts at tier 0 (or tier 2 only if `may_follow`), behind the refused, alive `hq` at tier 1.
3. `field` has no honest path at all for much of each cycle (24 s to 35 s here), so no ranking change helps there; the lever would be how soon `r8` to `r11` go back to `r7` and their next numbers reach `field`.

## Constraint

The obvious fix, ranking an honest path marked given up (or at TQ 0) ahead of a refused neighbour, is the order design 73 §3.4 chose to prevent: nodes that share a relay refuse it together, and following each other's last-resort offers makes a ring in which every offer is at TQ 0, so nothing ends it. That is the loop design 66 measured and design 73 §10.1 counts. An earlier version of this case's docstring said the same: ranking the given-up way first "would send honest nodes' data round in a loop". A fix must keep those loop counts.

**What is lost:** 10% to 26% of the data `field` sends over 300 s (18% to 36% lost in all), on a mesh where nobody lies about anything but distance.

**Done when:** a design, accepted, that says how a member leaves a refused tunnel hop for the honest way sooner without reopening design 66's loop, and its implementation makes `attack_wormhole_joins_the_honest_way_twice` read `HELD` over seeds 0 to 9 with design 66's and 73 §10.1's loop counts no worse, as `sim/tests/test_red_team.py` says. Nothing on the auth side is needed for that (table above). Then wf-121 can be completed; the forged case is wf-3vay.

## Traced (routing-engineer)

🤖 **routing-engineer**: seed 2 traced with each path's status and TTL (design 82 §1.1). All three candidates occur, in order: `r8` has no honest path at first, because `r7` routes through it (candidate 3, about 4 s), then waits 2 s for `r7`'s copy of the newest number (candidate 1). The largest part comes after that: the good-order route crosses `r9` to `r11` **one hop per OGM number**, because each of them had already passed the number on, marked, from the faster tunnel side. `field` still reads its own mark on `r11`'s path (candidate 2) when its refusal of `r2` lapses. Design 82 proposes passing a number on again once its route is in good order. A prototype takes seeds 0-9 from 68.8% to 84.6% delivered, and the tunnel's hold from 22.9% to 8.1%, with five of ten `HELD`.
