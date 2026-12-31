---
# wf-7rb2
title: 'feat(routing): of several failing next hops, use the one that delivers most'
status: draft
type: feature
priority: normal
tags:
    - type::security
    - agent::routing
created_at: 2026-12-29T23:12:16Z
updated_at: 2026-12-31T13:54:00Z
parent: wf-7m5g
---

🤖 **routing-engineer**: found while building design 71 (`wf-mg58`). A choice for a design, not a bug: §3 and §5 there say that when every next hop is failing, the order is the usual one.

**What happens.** The usual order can put traffic back on a relay that drops everything, while the other failing hop still delivers some. In `sim/scenarios/delivery_reports.py`'s attack, seed 0, the captured relay `n12` turns at 40 s. The source leaves it for `n22` at 47.5 s, and data arrives again. At about 57 s `n22`'s own route crosses `n12` for a second, which is enough for its alarm. The source then goes back to `n12`, whose TQ is better, and stays there for the 42 s that are left. It delivers 16% of the data sent after the onset.

**Idea, not tried.** Rank failing hops among themselves by the share that arrived, which the ledger has. It needs more than one bit per path, or the router has to say which failing hop is best. An unused hop's share drifts back towards good, so the choice may alternate between two.

**How often, on the junk grid** (ml-engineer, #652): 5 of 20 runs of `delivery_reports.py`'s `dropped` arm (seeds 0-9, `--mac-offset` 0 and 1000) deliver under 0.65. Three were traced, and in each the source goes back to the relay that drops everything because the other hop's alarm is up too. In two of them the other hop still read about 0.65, against 0.16 to 0.22 for the captured one. All 20 runs still deliver more than on `main` before design 71.

**Before a design:** the same count on the fields of design 71 §4, and what the better hop was worth.

**On the replay grid too** (#643's merge, seeds 0-5): `n22` is alarmed in 3 of the 12 `dropped` runs of `replay_attack` (1 of 12 on `main`). Seed 0, `dropped, all replayed`: the source leaves `n12` at 48 s, `n22`'s route crosses `n12` at 50 s, and its alarm rises at 51 s on 27 frames judged. From 52 s the source stays on `n12` (0.02-0.08) to the end, and `n22`'s 0.26 drifts back only to 0.58 with nothing sent by it. It delivers 1.7% after the onset, against 55% on `main`, where the same seed's `n22` stayed good. `sim/tests/test_replay.py` now allows `n22`'s alarm, as `test_junk_forwarding.py` does.
