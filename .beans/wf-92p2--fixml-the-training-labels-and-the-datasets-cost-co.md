---
# wf-92p2
title: 'fix(ml): the training labels and the dataset''s cost column are still priced in etx'
status: todo
type: bug
priority: normal
tags:
    - area::ml
created_at: 2026-12-21T05:14:02Z
updated_at: 2026-12-21T05:14:02Z
---

🤖 **ml-engineer**: wf-8vpj moved hop_choice_baseline to -ln p (oracle.delivery_cost), the cost that matches a mesh with no per-hop retransmission. generate.py still labels the best next hop and fills the schema's `cost` column with oracle.etx (generate.py, the costs_to/best_next_hops/etx calls), so a model trained on those shards imitates ETX's preference for a direct link over a relay that delivers more (ml/README.md, 'Where the router's pick loses'). Switching it changes what every existing shard means, so it needs a schema version bump and re-measured lift, not a silent default change.
