---
# wf-pwe4
title: 'feat(web): show delivery counts and the tracking switch'
status: completed
type: feature
priority: normal
tags:
    - area::ui
created_at: 2026-12-22T23:24:35Z
updated_at: 2026-12-22T23:24:35Z
---

The browser dashboard's half of wf-jufi (design 46 §5). `GetDeliveryStatus` and `LinkFeatures.track_data` exist, and the CLI, the TUI and the Prometheus exporter use them. The dashboard needs a delivery table on its Metrics tab and a switch beside the four gates in `components/links.rs`.

## Summary of Changes

- Metrics tab: a Delivery panel with, per destination and first hop, the share that arrived, when that was measured, and the frames sent and confirmed, the worst first. Empty, it says why.
- Links tab: a "Track delivery" switch below the four gates. It does not count towards the link's on, off or mixed state. A node's refusal is shown in its own words.
- A node too old for `GetDeliveryStatus` reads as one that tracks nothing.
