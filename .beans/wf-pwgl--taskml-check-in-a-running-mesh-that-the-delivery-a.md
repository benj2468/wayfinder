---
# wf-pwgl
title: 'task(ml): check in a running mesh that the delivery-aware next-hop model delivers more'
status: completed
type: task
priority: normal
tags:
    - area::ml
    - area::sim
created_at: 2026-12-27T12:19:36Z
updated_at: 2026-12-27T21:25:16Z
---

🤖 **ml-engineer**: found while building the delivery columns (wf-wjq8).

`ml/src/wayfinder_ml/delivery_baseline.py` finds that schema version 6's `delivery` and `delivery_judged` columns raise what the model's picks deliver by 7.9 and 8.8 points against a selective forwarder (two sets of 100 held-out fields), and by 2.4 over all insiders. That is the oracle's price of each pick, on rows from routers that kept using the insider. An earlier next-hop model that also scored well offline delivered no more in a running mesh (`ml/README.md`, "Steering a live mesh").

To do: let the model choose next hops in a running mesh, with the hook on `agent/ml/steering-experiment` (never merged), and count delivered packets for four policies on the same fields: today's router, the rule that lowers only a failing hop, the model without the two columns, the model with them. Report honest fields too, and whether a flow goes back to the insider once its ratio recovers (60 s half-life), so run well past 60 s after onset.

## Summary of Changes

- Measured with code that stays on the branch `agent/ml/steering-delivery` (`40284ec3`), not on `main`: it needs a router hook that no node uses. The tables are in `ml/README.md`, "The delivery reports in a running mesh".
- The two columns raise live delivery against a selective forwarder by 7.9 and 7.4 points (two pairs of models, 40 fields each), and by 2.6 against a grayhole.
- The rule that lowers only a failing hop gets that gain without a model. The hook steers more rows for the model than for the rule, so both were also run on the same rows against a selective forwarder: the model is behind by 2.1 to 3.6 points, resolved in three of four comparisons. Against a grayhole the two are level, not checked on the same rows. So no learned next-hop model is needed for this, and none is proposed.
- On honest fields the model gains about 0.6 points, with or without the columns; the rule costs 0.2 to 0.5.
- Most traffic stays off the insider for the 220 s after it turns: under the model with the columns its share is level at 20 to 21% in one run, and rises from 20 to 24% in the other (the router: about 30%). Single flows do go back: 81 to 88% of exits of 5 s or more end in a return, under every policy.
