---
# wf-sjgl
title: 'feat(routing): turn on delivery tracking per link, with an alarm'
status: completed
type: feature
priority: high
tags:
    - area::routing
    - area::driver
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T23:30:00Z
parent: wf-7m5g
blocked_by:
    - wf-hkix
    - wf-okch
---

PR B of design 46 §9.4: the `track_data` bit in `LinkFeatures` (off by default), the egress pinning and `LocalSendError::TxGated`, the oversize check in `plan_dispatch`, and the alarm. Tests 2b, 2c, 7 and 8.

## Summary of Changes

- `LinkFeatures::track_data`, off by default. With a boot epoch set, unicast
  data a host originates onto that link is tracked. Other links are not.
- `handle_local` returns a `LocalFrame` that names the link it settled on, and
  the shells send it there. It refuses a link that sends no data with
  `LocalSendError::TxGated`.
- `plan_dispatch` takes each link's fan-out, refuses tracked data over the
  link's frame size, and voids its number.
- `AlarmKind::DataNotDelivered`, raised on the first hop. `DeliveryEpochLost`
  moved to wf-ivmm, with the code that raises it.
