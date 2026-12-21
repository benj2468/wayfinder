---
# wf-4n88
title: 'feat(ml): split the router''s -ln p next-hop misses by what they are'
status: completed
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-21T05:14:02Z
updated_at: 2026-12-21T21:32:55Z
---

🤖 **ml-engineer**: under -ln p (wf-8vpj), the router's pick on MOBILE fields (train 0–29 / held out 30–49 and 50–79 / 80–99, 5 s rows of hop_choice_baseline) delivers under 95% of the best candidate now on 14.1% and 20.0% of rows, and only 5.8% and 11.0% of those misses are bypasses of a direct destination. The rest are not characterised. The settled `today` model scores 0.007 and 0.021 against the router's 0.031 and 0.065, so part of it may be the transient after links move. Split the misses (relay vs relay, onward path stale, seconds since a link moved, wf-166/wf-227 signatures) so the routing-engineer knows which part is a routing defect. ml/README.md, 'Where the router's pick loses'.

## Summary of Changes

`hop_choice.misses` classifies each of the router's `-ln p` misses as a bypass, a direct send while a relay delivers more, or a relay miss in the first hop or onward. It also dates each miss from when the pick last fit. `hop_choice_baseline` prints this as its sixth table, and `ml/README.md` ('What the rest of the misses are') has the numbers. On MOBILE fields, 97–99% of misses lie in the first hop and 97–98% have the router's TQ reading its pick strictly higher. 47–70% pick a first hop under 0.95 over a best one of at least 0.95, which is wf-227's shape. 23–29% have not fit for a full 30 s look-back, and 8–9% more never fit but had under 30 s of run behind them. That does not rule out lag: wf-227's lossy path has about 36 s of age-out, longer than the look-back. Direct sends are 26–35% of misses, the opposite error to wf-13uq.
