---
# wf-346
title: 'perf(routing): a next-hop challenge is sent on links its target is not on, costing a lora hub up to 18% of airtime'
status: todo
type: task
priority: normal
tags:
    - agent::routing
created_at: 2026-12-14T15:42:27Z
updated_at: 2026-12-31T13:53:58Z
---

🤖 **routing-engineer**: found while measuring wf-340 (details and the full table are in https://github.com/benj2468/wayfinder/issues/340#issuecomment-7704615770).

`poll_due_challenges` (`libs/wayfinder-driver-core/src/lib.rs:1096`) sends every next-hop challenge on every interface. That way an attacker who spoofs a member's source cannot steer the challenge to its own link. The doc there calls the fan-out affordable because a challenge is "a couple of dozen bytes and rare". On a multi-interface node, though, each link carries challenges for *all* the node's path neighbours, at up to one per neighbour per `seed_interval` (the largest `i_max`), and most of those targets are not on that link.

**Measured.** In wf-340's four-node LoRa scene (SF7/125 kHz, seed 0, `main` `1ae751a`, steady state 10–30 s), `field` is a three-interface hub. Of the 37 challenges it puts on `hq-field`, 34 are addressed to `rogue` and `victim`, which are not on that link. Those 34 take **18.4%** of the link's airtime at the default 200/2000 ms Trickle, against 1.6% for the challenges `hq` can answer. At an airtime-matched 1000/10000 ms schedule they take 3.3%.

**Why this is not a bug fix.** The every-interface rule is a deliberate security choice, and narrowing it changes who controls where a challenge goes. A few directions, each needing a design (design 41 is the nearest home):
- Send on the interfaces the neighbour has *answered* on before (`proof_iface`, `libs/batman/src/engine.rs:454`), and fall back to every interface only after a miss there.
- Leave the fan-out alone and state the cost in the duty-cycle budget (design 09): (all neighbours) / `i_max` per link.

My recommendation: make no change until a deployment runs a LoRa hub near its duty-cycle limit at an airtime-matched schedule. At such a schedule the waste is about 3%. Filing this so the measurement and the corrected cost formula do not close with wf-340.

---

_Migrated from GitHub issue #346 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._
