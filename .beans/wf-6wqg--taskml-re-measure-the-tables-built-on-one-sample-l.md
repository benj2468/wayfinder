---
# wf-6wqg
title: 'task(ml): re-measure the tables built on schema version 3 labels at version 5'
status: completed
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-22T23:42:29Z
updated_at: 2026-12-23T05:30:14Z
---

Schema version 4 (wf-lb7e) reads each link's p from its long-run delivery (Simulation.average_delivery) instead of one sample_channel draw. That changes labels on unfaded fields too, because the one draw carried FreeSpacePathLoss's 1.5 dB per-frame noise: on random_field.build_simulation seeds 0-9, sampled every 10 s from 10 s to 120 s (27 120 rows), 12 359 rows were labelled before and 12 860 after, and of the 10 218 labelled both ways 8 555 (83.7%) keep their slot. On build_faded_simulation the same sweep gives 12 402 / 13 542 labelled and 7 914 of 9 878 (80.1%) agreeing.

Schema version 5 (wf-1fad) then prices a path only over steps some router holds, which on the version-3 labels left about half the rows of a default field unlabelled.

## What to do

Re-run, at schema version 5 (both fixes), every ml/README.md figure computed from generate's labels, and correct each one or say it holds:
- 'Inspecting a dataset': the inspect output is re-run at version 5 in PR #497; check any figure in that section it does not cover.
- 'On attacked fields: the OGM-only baseline' (the moved-row table, seeds 100-219, and the 36.6% labelled share).
- 'What the routers can see of the insider: the honest twin' (moved-row counts; the twin columns do not depend on the label).
- The 'Status' section's claims about labelled training rows.
The commands are in each section. Numbers that do not depend on the label (forecast MAE, insider-locate) are unaffected.

## Summary of Changes

🤖 **ml-engineer**: re-ran every `ml/README.md` figure computed from `generate`'s labels at schema version 5, on `main` at 5fdb215, and corrected each:

- "On attacked fields: the OGM-only baseline" (`ml/README.md:658`): new table and gaps from `attack_baseline` on seeds 100-219 (held out 180-219). 97.5% of 3 304 562 rows are labelled (was 36.6%). The attack moves 51 156 held-out rows (was 6112). The model is now misled on 72.8% of moved rows against 42.1% for `argmax(tq)`, which is what imitation gives on rows no router can tell from the honest field. On a blackhole the model now beats `argmax(tq)` (56.3% against 30.3%), where at version 3 it did worse. On unmoved rows it leads by 21.8 points (was 19.8).
- The honest twin (`ml/README.md:751`): moved rows 113 834 (was 16 198), 90.0% unobservable (was 74.0%). The twin columns, which do not use the label, came out identical.
- "Inspecting a dataset" was already re-run at version 5 in #497. The note under it (`ml/README.md:117`) and the pending note at `ml/README.md:44` now say the figures are at version 5.
- Status (`ml/README.md:1007`): the claim that a model trains on the rows and beats the baseline holds (78.5% against 56.7% on unmoved rows; `tests/test_end_to_end.py` passes), so it is unchanged.

The router changed between the two measurements too (#500, #502, #509), so a change from the version-3 table is not the labels' alone. The README says so.
