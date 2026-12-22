---
# wf-hkix
title: 'feat(routing): tracked data and delivery-report packets, with a ledger at each end'
status: in-progress
type: feature
priority: high
tags:
    - area::routing
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T20:09:26Z
parent: wf-7m5g
---

PR A of design 46 §9.4: the four wire types, both ledgers, every packet-type gate, `set_boot_epoch` and the metric accessor. Tests 1, 1b, 2, 3, 4, 6 and 9. Inert in a real node: no shell calls the setter. Quote `.text + .rodata` before and after for `wayfinder-wl55jc` and `wayfinder-stm32f411`.
