---
# wf-d4op
title: 'feat(metrics): count dropped frames and raise overload and full-table alarms'
status: completed
type: feature
priority: normal
tags:
    - area::metrics
created_at: 2026-12-23T20:14:00Z
updated_at: 2026-12-23T22:00:00Z
---

A node that cannot send everything it is given only said so in its log. Nothing counted the frames a link failed to send or a board's full outgoing buffer refused, and the `TableSaturation` alarm was defined and displayed but never raised.

## Summary of Changes

- Per link: frames dropped because it was busy, frames dropped because it failed, and the share of recent sends dropped. For the node: frames a board's full outgoing buffer refused. All of it is in the router, so boards have it, and it reaches the API, `wayfinderctl`, both dashboards and the Prometheus exporter.
- New `Overloaded` alarm, once a quarter of recent frames are dropped for want of room. `LinkErrors` now also covers failed sends.
- `TableSaturation` is raised when a full table forgets or refuses an entry.
- New `RevocationForgotten` alarm, critical, when a full list drops a revocation still in force.

Where each target calls it:

- Boards: `libs/wayfinder-embedded-driver/src/lib.rs:1386` (`note_send_result`, after every send) and `:1330` (`note_staging`, once per pass).
- Host: `libs/wayfinder-driver/src/driver.rs:2740` (`note_send_result`, after every send).
- Both, for full tables: `CentralRouter::report_full_table` in `libs/wayfinder/src/lib.rs`, called from the receive path.

Not covered: a frame that a radio module or an operating system accepts and then loses. `TrafficFlood` is still never raised: see wf-f1od.
