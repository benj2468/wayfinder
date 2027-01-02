---
# wf-ojcq
title: 'feat(sim): cap each traffic class at a radio''s queue, and measure commands against video'
status: todo
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-31T13:53:58Z
parent: wf-wa92
---

Step 4 of design 72 (§4), needs step 1 and wf-f1ow. The simulator's radio queue is one FIFO of 32 frames with no classes. Give it the caps of §3.3 through the router's own classifier, in both engines (`sim/` and `libs/wayfinder-sandbox`, which `test_sandbox_parity.py` holds together), and turn the throwaway script posted on the design's PR into a scenario.

- **The rate too:** the scenario covers `tx_rate_kbit` at the four rates of §3.3's table, beside today's queue and the counted caps.
- **Overtaking:** for each rule it reports the most frames any frame was overtaken by, and how often the source's route changed. Design 72 §4 found 64 or more in 2 of 40 seeds today, 2 with caps and 4 at 2 Mbit/s, after a change of route. A delivery report counts such frames as lost.

Not done until every case of 64 or more is absent or explained, and until it is known why the route changes in more seeds with a rate (12 to 16 of 40) than without (2 or 3).

**Spec:** design 80 (`docs/design/80-traffic-classes-in-the-simulator.md`) says how the simulator gets each frame's class and models the caps and the rate.
