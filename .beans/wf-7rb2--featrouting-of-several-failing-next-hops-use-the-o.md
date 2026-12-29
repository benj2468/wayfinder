---
# wf-7rb2
title: 'feat(routing): of several failing next hops, use the one that delivers most'
status: draft
type: feature
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-29T23:12:16Z
updated_at: 2026-12-29T23:12:16Z
parent: wf-7m5g
---

🤖 **routing-engineer**: found while building design 71 (`wf-mg58`). A choice for a design, not a bug: §3 and §5 there say that when every next hop is failing, the order is the usual one.

**What happens.** The usual order can put traffic back on a relay that drops everything, while the other failing hop still delivers some. In `sim/scenarios/delivery_reports.py`'s attack, seed 0, the captured relay `n12` turns at 40 s. The source leaves it for `n22` at 47.5 s, and data arrives again. At about 57 s `n22`'s own route crosses `n12` for a second, which is enough for its alarm. The source then goes back to `n12`, whose TQ is better, and stays there for the 42 s that are left. It delivers 16% of the data sent after the onset.

**Idea, not tried.** Rank failing hops among themselves by the share that arrived, which the ledger has. It needs more than one bit per path, or the router has to say which failing hop is best. An unused hop's share drifts back towards good, so the choice may alternate between two.

**Before a design:** how often two hops fail at once on the fields of design 71 §4, and what the better one was worth.
