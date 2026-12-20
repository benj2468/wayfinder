---
# wf-w4ct
title: 'feat(ml): measure the link forecast given each neighbour''s position and velocity'
status: completed
type: task
priority: low
tags:
    - area::ml
created_at: 2026-12-19T20:32:52Z
updated_at: 2026-12-20T16:22:37Z
---

🤖 **ml-engineer**: follow-up to wf-9's link-trend baseline (ml/README.md, 'Forecasting a link'). A node's own link history forecasts a link's delivery 5-30 s ahead at most ~4% better than its present quality, on MOBILE fields (every radio at 10-25 m/s). The input that could do better is geometry: where the neighbour is and where it is heading. Before anyone proposes carrying position in a TVLV (a design doc, out of lane), measure the ceiling in the sim alone: add the true relative position and velocity of the pair as forecaster columns (the sim knows both), with GNSS-scale noise, and rerun link_trend_baseline on the same splits. If even true geometry gains little over present quality, wf-9's application (1) is not worth a wire change. Part of wf-9.

## Summary of Changes

`link_trend` gains two geometry columns (`distance`, `loss_ahead_db`) and the
geometry forecasters, and `link_trend_baseline.collect` records each pair's
relative position and velocity with seeded GNSS-scale error (`Gnss`, CLI
`--gnss-position-sigma`/`--gnss-velocity-sigma`). ml/README.md records the
result: on MOBILE fields geometry cuts the 5 s forecast error by 25% (48% on
moving links) and the 15 s error by 20%, insensitive to GNSS error up to
10 m / 1 m/s, so geometry is not ruled out. Whether it changes next-hop
choice and delivery is wf-u1k6.
