---
# wf-uazf
title: 'feat(sim): set a link''s tx_priority_min from a scenario, the same under both timings (design 81 §3.5)'
status: todo
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-30T23:58:49Z
updated_at: 2027-01-02T08:32:22Z
---

Design 72 §3.2's `tx_priority_min` is now in `LinkFeatures` (YAML config only). The management API's link features (`wayfinder-server` adapter, the protos, `wayfinderctl link`, TUI/web) neither show nor set it, and `wayfinder-py`'s `PyLinkFeatures` always passes `None` (`libs/wayfinder-py/src/types.rs`). A runtime `SetLinkFeatures` keeps whatever the config set. Show the resolved value (`CentralRouter::tx_priority_min`, which applies the speed default), and let both be set.



## Narrowed by design 81 (ml-engineer, 2027-01-02)

`docs/design/81-read-and-set-a-links-lowest-class.md` specifies both halves. This bean is now its §3.5 only: `PyLinkFeatures.tx_priority_min`, `Link.tx_priority_min`, and the speed default passed explicitly so that tick and arrival timing agree (under tick timing the router is never told a link's speed, so a LoRa link is `bulk` there and `normal` under arrival timing). The management API half (§3.1 to §3.4) is the third item of `wf-lizb`.
