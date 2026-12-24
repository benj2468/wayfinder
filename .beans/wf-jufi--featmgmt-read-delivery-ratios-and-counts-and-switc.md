---
# wf-jufi
title: 'feat(mgmt): read delivery ratios and counts, and switch tracking at runtime'
status: completed
type: feature
tags:
    - area::ui
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-23T00:10:00Z
parent: wf-7m5g
blocked_by:
    - wf-hkix
---

PR D of design 46 §9.4: the management read of §5 (protos, server, client, TUI; see the `add-metric` skill) and `track_data` in `LinkFeaturesData` for `SetConfig`.

## Summary of Changes

- `GetDeliveryStatus` returns both ledgers: per destination and first hop what
  was sent, confirmed and judged; per source what was received; both tables'
  occupancy; and every reason a frame can be missing from the counts.
- `track_data` in `LinkFeatures` (`SetConfig`) and `LinkFeaturesEntry`. Turning
  it on is refused on a node with no boot epoch.
- `wayfinderctl delivery` and `link set --track-data`, a Delivery table in the
  TUI's Metrics tab with `m` on the Links tab, and `wayfinder_delivery_*` in the
  Prometheus exporter.
- The web dashboard shows neither yet.
