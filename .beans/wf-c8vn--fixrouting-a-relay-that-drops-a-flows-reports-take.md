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

Design 71 §8 decision 2 accepted that a relay all of D's reports cross can take a flow by dropping its reports, at a price of about 25 points on that flow and 34 in the worst run (75%, 66 to 82). On the built router (#652) the same attack costs more. `sim/scenarios/chosen_flow.py`, M waits 40 frames and then drops 4 of every 8 by number, tracking on, arrival timing, seeds 0-3:

| measured to | delivered |
|---|---|
| 150 s | 55%, 55%, 55%, 63% |
| 300 s | 60%, 60%, 61%, 60% |
| 730 s | 69%, 61%, 63%, 61% |

wf-izh1 records 59 to 69% over 16 runs. So the built router loses 31 to 45 points where 25 (34 at worst) was accepted. The alarm still names N, the honest hop, in every run, and M's own alarm is up for 0 to 23% of the run.

Not traced: why the built router pays more than §5's prototype. wf-izh1 notes one difference (M carried 1 to 2% of the flow before the attack in the prototype, none here), which would not explain a cheaper attack on the prototype.

**Done when** the case reads `BY DESIGN` (delivery at least 66% on seeds 0-3, the accepted worst run), or Ben accepts the higher price in design 71 and the bound in `red_team.py` moves with it. Tracking is off by default, and the attack needs a layout where every report crosses the attacker.
