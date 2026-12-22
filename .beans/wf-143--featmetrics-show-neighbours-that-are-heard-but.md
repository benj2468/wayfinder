---
# wf-143
title: 'feat(metrics): show neighbours that are heard but never hear back (design 30 §6)'
status: completed
type: feature
created_at: 2026-11-27T20:09:52Z
updated_at: 2026-12-22T02:15:00Z
---

🤖 **routing-engineer**: follow-up deferred by design 30 (#142, for wf-136). Only actionable if that design is accepted and implemented. The `CentralRouter` count and accessor land with the implementation; this issue is the management API proto, server, client and TUI half, which is outside the routing lane.

---

_Migrated from GitHub issue #143 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

`NodeMetrics.unverified_neighbor_count` carries `CentralRouter::unverified_neighbor_count` to `wayfinderctl metrics`, the TUI, the dashboard and the Prometheus page.
