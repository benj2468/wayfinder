---
# wf-pwe4
title: 'feat(web): show delivery counts and the tracking switch'
status: todo
type: feature
priority: normal
tags:
    - area::ui
created_at: 2026-12-22T23:24:35Z
updated_at: 2026-12-22T23:24:35Z
---

The browser dashboard's half of wf-jufi (design 46 §5). `GetDeliveryStatus` and `LinkFeatures.track_data` exist, and the CLI, the TUI and the Prometheus exporter use them. The dashboard needs a delivery table on its Metrics tab and a switch beside the four gates in `components/links.rs`.
