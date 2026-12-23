---
# wf-w1f1
title: 'fix(routing): the echo ratio picks weak links on contended wi-fi'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-23T01:00:00Z
updated_at: 2026-12-23T01:00:00Z
---

Design 41 (wf-227) delivers 1.5 points less than design 34 alone (−2.5 to −0.5) on 60 still fields of three to seven hops with design 56's Wi-Fi radios (`WIFI_6M`). A first version of the wf-qbii fix does not remove it: −1.6 (−2.2 to −0.9) with that applied to both.

What the runs without that fix show, 57,600 packets each:

- Packets lost on the air go from 4.5% to 5.7%, nearly all of the rise on links that deliver 10 to 50% of single frames. Looped packets go from 3.9% to 4.2%.
- The ratio reads far below the link. Links delivering 60 to 80% have 26% of our OGMs echoed on average, where two independent crossings would give about half. Links delivering over 80% have 62%. Collisions and hidden nodes are the likely reason, not checked.

Tried, one change at a time, against the shipped rule:

| change | those fields | elsewhere |
|---|---|---|
| the first echo counts only itself, instead of filling the older emissions | +0.9 (−0.2 to +2.0) | without contention: still deep fields +1.1 (+0.3 to +1.9), the reroute sweep +1.3 (−0.0 to +2.7) before a failure and +0.9 (−0.3 to +2.2) after it. The contended 12-node grid: **−4.0 (−7.3 to −0.8)** |
| scale by the ratio instead of its square root | −3.4 (−5.3 to −1.7) | not run |
| re-flood the unscaled TQ, scale only our own ranking | −7.8 (−9.4 to −6.2), looped packets 12% | not run |

The first is the only lead. Its loss on the grid may be wf-qbii, so measure it again once that fix merges. It moves loops both ways (still default 0.104% to 0.076%, still deep 0.431% to 0.543%), so it is not the answer to wf-l00p.

## Summary of Changes

The first row, now that wf-qbii is fixed (design 61). A first echo counts only itself. With design 61 in, still deep Wi-Fi fields deliver the same as without design 41 (−0.8 to +0.6, and −1.1 to +0.1 on fresh seeds, against −1.6 and −2.1 before), and the grid loses nothing measurable (−0.5 to +0.1). Without contention design 41 gains more than it did. Design 41 §11, "After wf-w1f1", has every table.
