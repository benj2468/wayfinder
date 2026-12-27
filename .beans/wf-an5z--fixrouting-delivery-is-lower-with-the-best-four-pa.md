---
# wf-an5z
title: 'fix(routing): delivery is lower with the best four paths when the busiest relays are captured'
status: todo
type: bug
priority: normal
tags:
    - area::routing
    - area::sim
    - type::security
created_at: 2026-12-24T21:06:47Z
updated_at: 2026-12-24T21:06:47Z
---

🤖 **routing-engineer**: measured by the ml-engineer in the peer review of design 43's pull request (#563, wf-230).

**What was measured.** `compromised_sweep.py`'s episodes, paired on `main` (`dabd549e`) and design 43 (`4922602e`): the same fields, captured radios, flows and schedules. A captured radio keeps relaying adverts and drops every data frame. Seeds 0-19, `--mac-offset` 0 and 1000, 95% bootstrap over seeds.

| captured radios | delivered under attack | change | change in delivery lost to the capture |
|---|---|---|---|
| 1, random | 0.764 → 0.773 | +0.009 [-0.029, +0.039] | +0.024 [-0.000, +0.054] |
| 4, random | 0.565 → 0.526 | -0.039 [-0.089, +0.006] | +0.067 [+0.021, +0.115] |
| 1, busiest relay | 0.730 → 0.694 | -0.036 [-0.084, +0.008] | +0.070 [+0.032, +0.114] |
| 4, busiest relays | 0.450 → 0.350 | -0.100 [-0.148, -0.056] | +0.130 [+0.087, +0.177] |

**Why, as a guess.** Nobody has traced it. The captured radios keep a good TQ because they keep relaying adverts. A full record used to shut some of them out by accident of who was heard first, and now the best-TQ relays always get a slot.

**What would fix it.** Not slot admission alone: routing cannot see a relay that re-floods adverts and drops data, with or without design 43. It needs evidence that data arrived, which is what design 46's delivery reports (wf-7m5g) give a source. Start by tracing a few of the seeds that lost most, to confirm or replace the guess. This is the security and ml side's work, not the routing-engineer's.
