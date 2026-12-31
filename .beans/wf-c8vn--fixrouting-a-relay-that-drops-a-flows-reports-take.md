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
