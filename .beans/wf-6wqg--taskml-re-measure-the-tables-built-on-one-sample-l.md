---
# wf-6wqg
title: 'task(ml): re-measure the tables built on schema version 3 labels at version 5'
status: todo
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-22T23:42:29Z
updated_at: 2026-12-22T23:42:29Z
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
