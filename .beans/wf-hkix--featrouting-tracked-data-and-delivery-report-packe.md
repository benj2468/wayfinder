---
# wf-hkix
title: 'feat(routing): tracked data and delivery-report packets, with a ledger at each end'
status: completed
type: feature
priority: high
tags:
    - area::routing
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T22:48:00Z
parent: wf-7m5g
---

PR A of design 46 §9.4: the four wire types, both ledgers, every packet-type gate, `set_boot_epoch` and the metric accessor. Tests 1, 1b, 2, 3, 4, 6 and 9. Inert in a real node: no shell calls the setter. Quote `.text + .rodata` before and after for `wayfinder-wl55jc` and `wayfinder-stm32f411`.

## Summary of Changes

Shipped in three parts:

- #495: packet types 0x0f to 0x12, their gates, and relaying.
- #496: the source and receiver ledgers in `libs/wayfinder/src/delivery.rs`,
  with running totals at both ends for wf-cnt2.
- The PR that completes this bean: `libs/wayfinder/src/tracked.rs` connects
  them in `CentralRouter`, and every shell sends the reports that fall due. A
  host keeps rows for 16 destinations and 32 sources; a board keeps none.

It stays inert until wf-ivmm calls
`set_boot_epoch`. The per-interface setting is wf-sjgl.
