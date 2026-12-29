---
# wf-pwgl
title: 'task(ml): check in a running mesh that the delivery-aware next-hop model delivers more'
status: todo
type: task
priority: normal
tags:
    - area::ml
    - area::sim
created_at: 2026-12-27T12:19:36Z
updated_at: 2026-12-27T12:19:36Z
---

🤖 **ml-engineer**: found while building the delivery columns (wf-wjq8).

`ml/src/wayfinder_ml/delivery_baseline.py` finds that schema version 6's `delivery` and `delivery_judged` columns raise what the model's picks deliver by 7.9 and 8.8 points against a selective forwarder (two sets of 100 held-out fields), and by 2.4 over all insiders. That is the oracle's price of each pick, on rows from routers that kept using the insider. An earlier next-hop model that also scored well offline delivered no more in a running mesh (`ml/README.md`, "Steering a live mesh").

To do: let the model choose next hops in a running mesh, with the hook on `agent/ml/steering-experiment` (never merged), and count delivered packets for four policies on the same fields: today's router, the rule that lowers only a failing hop, the model without the two columns, the model with them. Report honest fields too, and whether a flow goes back to the insider once its ratio recovers (60 s half-life), so run well past 60 s after onset.
