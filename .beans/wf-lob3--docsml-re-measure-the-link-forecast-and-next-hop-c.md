---
# wf-lob3
title: 'docs(ml): re-measure the link-forecast and next-hop-choice tables on today''s main'
status: todo
type: task
priority: normal
tags:
    - area::ml
created_at: 2026-12-29T21:24:32Z
updated_at: 2026-12-29T21:24:32Z
---

🤖 **ml-engineer**: found while checking wf-c02w.

The tables in `ml/README.md` under "Forecasting a link" and "Does the forecast change the next hop?" predate a week of changes to the router and to the sim, which now draws each run's OGM schedule from its seed (#551). Today's `main` gives different ones, and which change moved them was not traced. The attacked-field table moved with #563 and not with the schedule (`ml/README.md`, "What moved this table"), so try that commit first. On `main` at 4525a5c6, same seeds, 5 s rows, first split / second split:

| | README | now |
|---|---|---|
| router's regret now, `-ln p` | 0.031 / 0.065 | 0.022 / 0.046 |
| router missed | 14.1% / 20.0% | 11.6% / 21.4% |
| product metric, regret now | 0.063 / 0.096 | 0.021 / 0.041 |
| `today` metric agrees with the router | 62.2% / 59.5% | 48.9% / 46.2% |

Two conclusions there may not hold any more:

- "The product does not close anything; it opens a gap": the bare product now loses less than the router on both splits. That is a score on a map. In delivery measured in the sim it lost (#430), so it is no case for the metric.
- "No geometry-fed ranking beats the router at either horizon": at 15 s, `quality + loss ahead` now has less regret on the first split (0.067 against 0.069) and more on the second (0.146 against 0.132).

`path_metric.py`'s `today` is also a poorer model of the router than it was. Find what it leaves out before reading more into that table.

To do:

- Re-run both scripts with the README's commands, and correct the tables and conclusions.
- Switch both from `FieldDraw.delivery_at` to `FieldDraw.average_delivery`, which counts the per-frame noise. On these runs that changes no order of policies or path metrics, and moves the router's regret by -2% to +16%.
