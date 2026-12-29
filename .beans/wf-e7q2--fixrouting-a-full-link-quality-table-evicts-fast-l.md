---
# wf-e7q2
title: 'fix(routing): a full link-quality table evicts the links that measure no signal first, which are the fast ones'
status: completed
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-22T00:20:00Z
updated_at: 2026-12-24T19:20:50Z
---

🤖 Found by reading the code while fixing wf-k7rq. Reproduced since: `capacity_eviction_keeps_a_link_that_measures_no_signal` in that file is marked `#[known_bug("wf-e7q2")]`.

When `LinkQualityTable::update` (`libs/wayfinder/src/link_quality.rs`) needs a slot and the table is full, it replaces the row with the lowest `ewma_quality`. That is an `Option`, and `None` is the lowest, so a row for raw L2 or UDP goes before any LoRa row, however weak. A neighbour that loses its fast row is sent to over LoRa until the next frame arrives on the fast link, which in turn evicts another fast row.

**When it applies.** More (neighbour, interface) pairs than `LINK_QUALITY` slots: 64 by default, 1024 on a host node, 16 on the smallest boards.

**A likely fix.** Evict the row that has been silent longest (`last_heard`, added with wf-k7rq), then the slower link, then the lower quality. `capacity_eviction_replaces_weakest_entry` pins today's rule and would change.

## Summary of Changes

A full link-quality table now drops the row an egress decision would want last: gone quiet, then the slower link, then the lower quality, and of equals the one silent longest. The new row is always admitted, because its quality clamps the TQ of the frame being received.

The caller is `CentralRouter::handle_frame` (`libs/wayfinder/src/lib.rs:2029`, `LinkQualityTable::observe`), which every shell's received frames go through.
