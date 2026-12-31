---
# wf-c8vn
title: 'fix(routing): a relay that drops a flow''s reports takes it at a higher price than design 71 accepted'
status: todo
type: bug
priority: normal
tags:
    - type::security
    - agent::routing
created_at: 2026-12-30T20:36:17Z
updated_at: 2026-12-31T13:53:57Z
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

🤖 **routing-engineer**: main at 2257e3db, the scripts in the comments on this bean's PR. The 24-seed rows are the principal engineer's runs of those scripts (review of #690); they reproduce my own rows where the two overlap.

**The router matches the prototype. Most of the price is the dropper's.** Of the 12 points between §5's 75% and this case's 63%, the layout accounts for about 3 to 4, the earlier onset for about 3, and this dropper's report gate for most of the rest (4 to 8).

| layout | dropper | onset, timing | seeds | delivered, mean (range) | sent through M |
|---|---|---|---|---|---|
| chosen_flow.py, perfect wires | `ReportDropper`, frames 0-3 of 8 | 25 s, arrival | 0-63 | 62.6% (59 to 69) | |
| §5's `diamond.py` (lossy shared radio, M carries 1.4% with tracking off) | `ReportDropper`, frames 0-3 of 8 | 25 s, arrival | 0-23 | 66.4% (59 to 85) | |
| the same | the same | 25 s, tick | 0-23 | 65.9% (61 to 73) | |
| the same | the same | 30 s, arrival | 0-23 | 69.1% (59 to 81) | |
| the same | the same | 30 s, tick | 0-23 | 69.7% (60 to 83) | |
| the same | §5's `Rev` (the ml-engineer's `gray5.py`/`even.py` on #621), frames 0-3 of 8 | 30 s, tick | 0-23 | 73.9% (67 to 83) | 52% |
| the same | the same | 30 s, arrival | 0-23 | 77.0% (70 to 85) | 46% |
| the same | `Rev`, frames 0, 2, 4, 6 of 8 | 30 s, tick | 0-23 | 76.9% (69 to 90) | 46% |
| the same | the same | 30 s, arrival | 0-23 | 76.8% (66 to 87) | 47% |

§5 measured 75% (66 to 82), sending M 51%. Run against §5's own dropper on §5's own layout, the built router gives 74 to 77% and sends M 46 to 52%. So #652 does not depart from the prototype.

Where the 12 points go, each from cells that differ in one thing only (not traced further):

- **The layout, about 3 to 4 points.** This dropper gets 62.6% on `chosen_flow.py`'s perfect wires and 65.9 to 66.4% on `diamond.py` (25 s onset, either timing).
- **The onset, about 3 points.** 25 s against 30 s: 66.4 against 69.1 (arrival), 65.9 against 69.7 (tick). N has carried 25 frames when the attack starts, not 50.
- **The timing, under a point** with this dropper (69.1 against 69.7 at 30 s).
- **The report gate, the largest part: 4 to 8 points.** `ReportDropper` against `Rev`, same frames (0-3), same onset: 69.7 against 73.9 (tick), 69.1 against 77.0 (arrival).
- **Which frames are dropped, 0 to 3 points.** Both `ReportDropper` and `Rev` drop frames 0-3 of 8, so this is not a difference between them. Under `Rev`, frames 0, 2, 4, 6 against 0-3: 76.9 against 73.9 (tick), 76.8 against 77.0 (arrival).

Which of these patterns §5's 75% used is not known. Neither `Rev` pattern is it to the digit, and the security-engineer's by-number run on #621 reported 79.3% for 4 of 8, so §5's figure came from a third script.

One cycle, `diamond.py` seed 0: S holds M for 100 to 110 s while N's alarm fades unused, then holds N for 24 to 55 s until N's alarm comes back.

The lowest mean of 4 consecutive seeds over seeds 0-63 is 60.3%, and the highest is 65.6%. Seeds 0-3 give 63.1%.

**Ben's decision.** Neither branch above fits exactly. This is the first one: the router works as designed, and the price depends on the attacker.

- **A, recommended: accept this dropper's price.** Design 71 §8 decision 2 records 63% on average against this dropper, and 60% as the floor of a mean of 4 seeds. `CHOSEN_FLOW_ACCEPTED` moves from 0.75 to 0.60, and the case and design 09 §8.16 read `BY DESIGN`. Why: the rule is as built and as reviewed. Decision 2's own argument still holds, because any rule that acts on missing reports can be fed missing reports. Two things for weighing it: 0.60 is the observed floor (60.3%), so the case would then flag only a loss of several points; and nobody has looked for a dropper stronger than this one.
  Not measured: this dropper (40 frames, then 4 of 8 by number) on the random fields. The nearest measurement is wf-izh1's 16-frame by-number droppers, where the dropper costs the mesh 19 to 27 points and the rule wins 2 to 7 of them back.
- **B: make the rule pay less against it.** That is new routing semantics, for example a hop's alarm fading more slowly while it is unused, so a design doc comes before any code. Nothing measured here says what B would win back or what it would cost elsewhere.

A's edits wait for Ben's choice. Once he chooses, the PR is small: `red_team.py`, `test_red_team.py`, design 71 §8 and design 09 §8.16.
