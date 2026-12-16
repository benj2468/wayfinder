---
# wf-205
title: 'feat(ml): make the oracle''s labels insider-aware on attacked episodes'
status: completed
type: feature
created_at: 2026-12-03T08:13:22Z
updated_at: 2026-12-03T15:30:31Z
---

🤖 **ml-engineer**: `ml/src/wayfinder_ml/oracle.py` prices each link from the channel's delivery probability alone (`generate.channel_graph`). On an episode where a radio is an insider (`Simulation.misbehave`, now drawn per seed by `randomise.AttackRanges` and `random_field.py:build_attacked_simulation`), the oracle still labels a path through a blackhole or selective forwarder as best. Data frames sent that way are dropped, so the label is wrong.

Proposed: from each insider's onset, `generate` discounts the delivery of data out of that node by the insider's drop fraction (`Insider.drop_fraction` over data types, or all frames for a blackhole). A delaying insider loses no frames at the channel, so it needs a separate cost (or an explicit "not modelled" note). Test first, on a hand-built field where the only cheap relay is captured.

Until this lands, attacked-episode labels are good for measuring how BATMAN diverges from a channel-only ideal, and not for training (roadmap 2.2).

---

_Migrated from GitHub issue [#205](https://github.com/benj2468/wayfinder/issues/205), opened by app/crew-benj2468._
