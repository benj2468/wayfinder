---
# wf-ivmm
title: 'feat(tap): keep a boot counter for delivery tracking'
status: completed
type: feature
tags:
    - area::driver
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T23:25:00Z
parent: wf-7m5g
blocked_by:
    - wf-hkix
---

PR C of design 46 §9.4: the counter file over `FileStore`, bound to the node's identity and written before it is used (§3.1). Test 10. Also `AlarmKind::DeliveryEpochLost`, raised when the record is unreadable or bound to another key (§5).

## Summary of Changes

- `bins/wayfinder-tap/src/boot_epoch.rs` keeps the counter in
  `<runtime_state_path>.boot-epoch`, stored and flushed before it is used, and
  hands it to `set_boot_epoch` (`main.rs:929`). A node with no `runtime_state_path` or no identity key
  gets none.
- A record bound to another key carries on above it instead of failing closed,
  because installing a new identity leaves exactly that. Design 46 §3.1 says
  why.
- `AlarmKind::DeliveryEpochLost` when the record is unreadable or cannot be
  written.
