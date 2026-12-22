---
# wf-r4sm
title: 'chore(ml): re-run the attacked-field baselines on the corrected labels'
status: todo
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-22T20:50:00Z
updated_at: 2026-12-22T20:50:00Z
---

`ml/README.md`, "On attacked fields: the OGM-only baseline", and the moved-row counts of "the honest twin" after it were measured on labels at schema version 3, which wf-1fad found wrong. Re-run `wayfinder_ml.attack_baseline` and `wayfinder_ml.insider_twin` with the commands given there, replace the figures and the findings that change, and drop the "Figures labelled the old way" note.
