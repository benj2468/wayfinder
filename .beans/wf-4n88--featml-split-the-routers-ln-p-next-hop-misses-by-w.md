---
# wf-4n88
title: 'feat(ml): split the router''s -ln p next-hop misses by what they are'
status: todo
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-21T05:14:02Z
updated_at: 2026-12-21T05:14:02Z
---

🤖 **ml-engineer**: under -ln p (wf-8vpj), the router's pick on MOBILE fields (train 0–29 / held out 30–49 and 50–79 / 80–99, 5 s rows of hop_choice_baseline) delivers under 95% of the best candidate now on 14.1% and 20.0% of rows, and only 5.8% and 11.0% of those misses are bypasses of a direct destination. The rest are not characterised. The settled `today` model scores 0.007 and 0.021 against the router's 0.031 and 0.065, so part of it may be the transient after links move. Split the misses (relay vs relay, onward path stale, seconds since a link moved, wf-166/wf-227 signatures) so the routing-engineer knows which part is a routing defect. ml/README.md, 'Where the router's pick loses'.
