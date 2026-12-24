---
# wf-0gqn
title: 'fix(auth): replay-counter rows are never freed, so a long-running node drops every new neighbour''s directed frames'
status: completed
type: bug
priority: high
tags:
    - area::auth
    - area::routing
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T14:40:26Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `a_new_neighbor_is_heard_after_as_many_departed_ones_as_there_are_rows` in `libs/wayfinder/src/auth/pairwise.rs`.

**Where.** `libs/wayfinder/src/auth/pairwise.rs:430`, `accept_recv_counter_windowed`.

`recv_counters` rows are removed only in `evict_neighbor`, on a revocation. When the table is full, a new source gets `NoSlot` and its frame is dropped. Capacity is 8 on the STM32 relays and 16 on the nRF and ESP32 boards.

**Case.** A fixed relay has heard authenticated frames directly from 8 members since boot. The 9th member's directed frames are dropped until a reboot, even if the first 8 left long ago. Its OGMs still verify, so it looks present.

**Smallest fix.** When the push fails, replace a row whose MAC is no longer in `neighbors`, and retry. Don't delete rows when a certificate expires: that reopens the replay window more often than needed.

## Summary of Changes

With `recv_counters` full, a new member's first authenticated frame now takes over the row silent for longest among members whose key is no longer in `neighbors` (`insert_recv_window` in `libs/wayfinder/src/auth/pairwise.rs`). The two tables have the same capacity and a frame's sender is always in `neighbors`, so such a row always exists. Nothing is dropped when a certificate expires.

Every node, board or host, reaches this through `wayfinder_driver_core::handle_link_result`, which checks a frame with `verify_directed`, `verify_fanout` and `verify_directed_nonce_fresh` (`libs/wayfinder-driver-core/src/lib.rs:437`), and through `verify_keepalive` (`libs/wayfinder/src/lib.rs:2278`).
