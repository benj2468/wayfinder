---
# wf-92p2
title: 'fix(ml): the training labels and the dataset''s cost column are still priced in etx'
status: completed
type: bug
priority: normal
tags:
    - area::ml
created_at: 2026-12-21T05:14:02Z
updated_at: 2026-12-21T19:27:11Z
---

🤖 **ml-engineer**: wf-8vpj moved hop_choice_baseline to -ln p (oracle.delivery_cost), the cost that matches a mesh with no per-hop retransmission. generate.py still labels the best next hop and fills the schema's `cost` column with oracle.etx (generate.py, the costs_to/best_next_hops/etx calls), so a model trained on those shards imitates ETX's preference for a direct link over a relay that delivers more (ml/README.md, 'Where the router's pick loses'). Switching it changes what every existing shard means, so it needs a schema version bump and re-measured lift, not a silent default change.

## Summary of Changes

🤖 **ml-engineer**: `generate.LABEL_COST` is `oracle.delivery_cost` (`-ln p`): the labels and the `cost` column are priced in it, and `SCHEMA_VERSION` is 3, so a version-2 (ETX) shard is refused. `inspect` reports `regret (-ln p)`. Re-measured on seeds 100–219: the attack moves 3.8× as many held-out rows (6112 against 1621), the model still beats `argmax(tq)` by 19.8 points on unmoved rows, and it is now misled more than `argmax(tq)` on moved rows in every behaviour (60.2% against 40.8%). See ml/README.md, "On attacked fields".
