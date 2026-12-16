---
# wf-148
title: 'feat(sim): red-team case for an outsider transmitting from range, with no place on the link'
status: completed
type: feature
created_at: 2026-11-28T17:09:06Z
updated_at: 2026-11-30T14:58:16Z
---

🤖 **ml-engineer**: a proposal for the security-engineer's battery (`sim/scenarios/red_team.py`).

New primitive (branch `agent/ml/adversary-transmit`): `Simulation.inject`/`flood` accept an `adversary.Adversary` (a position) as the source, with the `link` to transmit into. No node, no membership; the link's channel from that position decides who hears it, and on a `Medium` link its frames take airtime and collide. It ignores the duty cycle.

Case worth adding: on an authenticated mesh over a contended LoRa link, an out-of-topology transmitter floods junk. Expected, **not yet measured**: forgery HELD (nothing new is accepted), availability GAP (collisions cost delivery). Report delivery ratio against attacker distance and rate.

---

_Migrated from GitHub issue [#148](https://github.com/benj2468/wayfinder/issues/148), opened by benj2468._
