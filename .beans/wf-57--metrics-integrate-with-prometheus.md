---
# wf-57
title: 'metrics: Integrate with prometheus'
status: completed
type: task
created_at: 2026-09-28T04:43:34Z
updated_at: 2026-12-22T00:10:00Z
---

> Imported from GitLab wf-55, opened 2026-09-06.

---

_Migrated from GitHub issue #57 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

`wayfinderctl exporter` serves a node's state to Prometheus at `/metrics`. It
reads the node over the management API (TLS or serial), so it covers boards as
well as hosts, and needs no change to any node. It exports node health, table
occupancy, drop counters, per-interface rates, link quality, routes, alarms and
certificate expiry; the README has a scrape config and example alert rules.
