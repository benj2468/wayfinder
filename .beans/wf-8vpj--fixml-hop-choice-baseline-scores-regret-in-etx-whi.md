---
# wf-8vpj
title: 'fix(ml): hop_choice_baseline scores regret in etx, which assumes a per-hop retransmission the mesh does not do'
status: todo
type: bug
priority: normal
tags:
    - area::ml
created_at: 2026-12-21T04:14:48Z
updated_at: 2026-12-21T04:14:48Z
---

🤖 **routing-engineer**: `ml/src/wayfinder_ml/oracle.py` prices a link at `etx(p) = 1/p`, the expected number of transmissions when a lost frame is re-sent until it gets through. Nothing on wayfinder's data path re-sends a lost frame per hop (`libs/batman`, `libs/wayfinder`, `wayfinder-driver-core`). So a flow's delivery is the product of its hops' delivery, and the additive cost that ranks paths by delivery is `-ln(p)`.

The two costs disagree on exactly the rows wf-13uq is about. A 0.884 direct link beats two 0.946 hops under ETX (1.13 against 2.11), but loses to them under `-ln(p)` (0.123 against 0.111). wf-13uq's section of 2026-12-21 has the numbers: a router built with the product metric that `hop_choice_baseline` recommends cuts ETX regret from 0.401 to 0.132 on split 0–29 → 30–49. In the same session, the reroute sweep's pre-failure delivery falls from 0.866 to 0.771, and the mobility sweep's working share falls from 85.6% to 75.0% (default fields) and from 62.3% to 47.8% (deep fields). Rescored with `-ln(p)`, the product router's regret is 0.067 against main's 0.031.

What to decide: whether `hop_choice`/`oracle` should score in `-ln(p)` (or report both), and which of the ml README's conclusions built on ETX regret (wf-u1k6, #422) still hold under it.
