---
# wf-c8vn
title: 'fix(routing): a relay that drops a flow''s reports takes it at a higher price than design 71 accepted'
status: todo
type: bug
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-30T20:36:17Z
updated_at: 2026-12-30T20:36:17Z
---

🤖 **security-engineer**: found while adding the red-team case for design 71 §5's chosen flow (`attack_insider_takes_a_chosen_flow`, `GAP`).

Design 71 §8 decision 2 accepted that a relay all of D's reports cross can take a flow by dropping its reports, at 75% delivered on that flow: the mean of 8 runs to 730 s (66 to 82). On the built router (#652) the same attack, measured the same way, costs more. `sim/scenarios/chosen_flow.py`, M waits 40 frames and then drops 4 of every 8 by number, tracking on, arrival timing, seeds 0-3:

| measured to | delivered |
|---|---|
| 150 s | 55%, 55%, 55%, 63% |
| 300 s | 60%, 60%, 61%, 60% |
| 730 s | 69%, 61%, 63%, 61% |

wf-izh1 records 59 to 69% over 16 runs. So the built router delivers 62 to 63% on average (the battery case's mean of 4 seeds from any of seeds 0 to 3), where 75% was accepted. The alarm still names N, the honest hop, in every run, and M's own alarm is up for 0 to 23% of the run.

Not traced: why the built router pays more than §5's prototype. wf-izh1 notes one difference (M carried 1 to 2% of the flow before the attack in the prototype, none here). Whether it explains the gap is what the trace below decides.

**First step: the trace, not a fix.** Recommended because the cause is unknown and the two measurements differ in their layout as well as their router: in §5's prototype `M` carried 1 to 2% of the flow before the attack, on `chosen_flow.py`'s perfect wires none. Run the built router on §5's layout (`M` carrying that share before the onset), 8 seeds to 730 s:

- **75% or more there:** the router works as accepted and the extra price is this layout's. Then it is Ben's decision, and I recommend he accepts it: design 71 §8 decision 2 records this layout's 63%, `CHOSEN_FLOW_ACCEPTED` in `red_team.py` moves to it, and the case reads `BY DESIGN`.
- **Under 75% there too:** the built router departs from the prototype, and it is a routing fix: find where #652's rule differs from §5's and make it pay no more than was accepted.

**Done when** `attack_insider_takes_a_chosen_flow` reads `BY DESIGN` (mean delivery of 4 seeds to 730 s at least the accepted mean) on seeds 0-3, by either path above. Tracking is off by default, and the attack needs a layout where every report crosses the attacker.

## Traced

🤖 **routing-engineer**: main at 2257e3db, `timing="arrival"` unless said, the scripts in the comments on this bean's PR.

**The router matches the prototype. The dropper is stronger than §5's.** The bean's two branches split on layout, but the layout is not the cause. The 12 points come from the attacker.

| layout | dropper | seeds | delivered, mean (range) | sent through M |
|---|---|---|---|---|
| chosen_flow.py, perfect wires | `ReportDropper`, first 4 of 8 | 0-63 | 62.6% (59 to 69) | |
| §5's `diamond.py` (lossy shared radio, M carries 1.4% with tracking off) | `ReportDropper`, first 4 of 8 | 0-7 | 63.0% (59 to 67) | 74% |
| the same, onset 30 s, `tick` | `ReportDropper`, first 4 of 8 | 0-23 | 69.9% (60 to 84) | |
| the same, onset 30 s, `tick` | §5's `Rev` (from the ml-engineer's `gray5.py`/`even.py` on #621), frames 0-3 of 8 | 0-23 | 73.9% (67 to 83) | 52% |
| the same, onset 30 s, `tick` | §5's `Even`, frames 0, 2, 4, 6 of 8 | 0-23 | 76.9% (69 to 90) | 46% |

§5 measured 75% (66 to 82), sending M 51%. Run against §5's own dropper on §5's own layout, the built router gives 74 to 77% and sends M 46 to 52%. So #652 does not depart from the prototype.

What makes this case's dropper stronger, from the rows above, one change at a time (not traced further):

- **Onset at 25 s instead of 30 s** (about 5 points, 8 seeds; noisy). N has carried 25 frames when the attack starts, not 50.
- **Its report gate and run count** (`ReportDropper` against `Rev`, about 4 points).
- **Dropping frames 0-3 rather than 0, 2, 4, 6** (about 3 points).

One cycle, `diamond.py` seed 0: S holds M for 100 to 110 s while N's alarm fades unused, then holds N for 24 to 55 s until N's alarm comes back.

The lowest mean of 4 consecutive seeds over seeds 0-63 is 60.3%, and the highest is 65.6%. Seeds 0-3 give 63.1%.

**Ben's decision.** Neither branch above fits exactly. This is the first one: the router works as designed, and the price depends on the attacker.

- **A, recommended: accept this dropper's price.** Design 71 §8 decision 2 records 63% on average against this dropper, and 60% as the floor of a mean of 4 seeds. `CHOSEN_FLOW_ACCEPTED` moves from 0.75 to 0.60, and the case and design 09 §8.16 read `BY DESIGN`. Why: the rule is as built and as reviewed. Decision 2's own argument still holds, because any rule that acts on missing reports can be fed missing reports. On the random fields the same dropper costs about a point.
- **B: make the rule pay less against it.** That is new routing semantics, for example a hop's alarm fading more slowly while it is unused, so a design doc comes before any code. Nothing measured here says what B would win back or what it would cost elsewhere.

A's edits wait for Ben's choice. Once he chooses, the PR is small: `red_team.py`, `test_red_team.py`, design 71 §8 and design 09 §8.16.
