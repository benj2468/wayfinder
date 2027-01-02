---
# wf-2y2l
title: 'fix(routing): a member that refused the tunnel keeps it as a last resort while the honest way follows it back'
status: todo
type: bug
priority: normal
tags:
    - agent::routing
created_at: 2027-01-02T07:42:05Z
updated_at: 2027-01-02T07:42:05Z
---

🤖 **security-engineer**:

What is left of wf-121 after design 73 step 1. `attack_wormhole_joins_the_honest_way_twice` (`sim/scenarios/red_team.py`) is still `GAP` at 04803c72: 82%, 67% and 64% delivered on seeds 0 to 2, the tunnel holding `field -> hq` 9%, 25% and 27% of the time. It is caught in the end (99.6% to 100% in the last quarter), so the loss is how long each catch takes.

**The delivery check is not what is slow.** Traced on seed 2, with `next_hop(n, "hq")` every 0.25 s (times from the wormhole opening):

- `field` refuses `hq` within 3.5 s and `r2` within 2 s. `r8` refuses its tunnel hops in turn.
- While `field` uses a refused tunnel hop, the honest relays route to it: from 28.5 s to 30.5 s `r11>field r10>r11 r9>r10 r8>r9`, and `field>r2`. `r8` has refused its own tunnel hops and still follows the chain back into the tunnel through `field`.
- `field` then holds no path through `r11` at all for most of 24 s to 35 s (`originator_table`: paths to `hq` only via `hq` and `r2`). When `r11` offers one (26.5 s) it is at TQ 0, and `field` keeps the refused `hq` over it. This is consistent with `rank` (`libs/batman/src/engine.rs:455`) putting a refused, alive neighbour at tier 1 over a path marked given up by a node `field` may not follow (tier 0, `may_follow`), but the route status on that path was not read, because the sim does not expose it.
- `field` takes the honest way at 35.5 s, only after `r8` to `r11` have moved back to `r7` (21 s to 26 s) and their next numbers reach it. The same cycle repeats at 39.75 s, 44 s, 84.75 s and 128 s, as `r8` and `field` each try their other tunnel hop.

**What is lost:** about a third of the data `field` sends over 300 s, on a mesh where nobody lies about anything but distance. Nothing on the auth side can shorten it: the refusal is already in place when the data is lost, and the route is chosen by the engine.

**Done when:** `attack_wormhole_joins_the_honest_way_twice` reads `HELD` over seeds 0 to 9 with design 66 and 73 loop counts no worse, and `sim/tests/test_red_team.py` says so. Then wf-121 can be completed; the forged case is wf-3vay.
