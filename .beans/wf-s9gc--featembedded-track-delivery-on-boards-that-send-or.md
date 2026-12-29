---
# wf-s9gc
title: 'feat(embedded): track delivery on boards that send or receive their own data'
status: draft
type: feature
priority: low
tags:
    - area::embedded
    - area::routing
created_at: 2026-12-23T17:40:31Z
updated_at: 2026-12-23T17:40:31Z
parent: wf-7m5g
---

Asked for by Ben, 2026-12-23. Delivery tracking (design 46) works at the two ends of a flow, and today only Linux nodes are ends: a board relays, and `wayfinder-embedded-driver` has no local host device. So this only matters once a board has its own data to send or receive, and it belongs with the work that adds that.

What such a board then needs:

- **To receive:** reporting rows in its capacity profile (`reporting_sources`, 0 on every board today). Without them it sends no reports, and a source that tracks traffic to it judges every frame lost and raises `DataNotDelivered`. No boot counter is needed for this half.
- **To send:** rows for `tracked_dests`, and a boot epoch for `set_boot_epoch`: a number that is higher at every boot and stored before it is used.
- **A design for that counter, first.** The host's file does not carry over: one `FlashStore` write per boot erases a flash page every boot (design 46 §3.1), so a board that restarts often wears it out. Storing a block of numbers ahead does not help by itself, since every boot still has to record that it took one.
- **Flash and RAM.** The rows also link the ledger code that boards leave out today. The STM32WL55 is close to its stack limit, so measure it first.
