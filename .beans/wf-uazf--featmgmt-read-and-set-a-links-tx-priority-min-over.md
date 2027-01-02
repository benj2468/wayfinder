---
# wf-uazf
title: 'feat(mgmt): read and set a link''s tx_priority_min over the management api and from the sim'
status: todo
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-30T23:58:49Z
updated_at: 2026-12-31T13:53:57Z
---

Design 72 §3.2's `tx_priority_min` is now in `LinkFeatures` (YAML config only). The management API's link features (`wayfinder-server` adapter, the protos, `wayfinderctl link`, TUI/web) neither show nor set it, and `wayfinder-py`'s `PyLinkFeatures` always passes `None` (`libs/wayfinder-py/src/types.rs`). A runtime `SetLinkFeatures` keeps whatever the config set. Show the resolved value (`CentralRouter::tx_priority_min`, which applies the speed default), and let both be set.

Specified by design 81 (`docs/design/81-read-and-set-a-links-lowest-class.md`), in two PRs: §3.5 the simulator (`PyLinkFeatures.tx_priority_min`, `Link.tx_priority_min`, and the router told each link's speed under both timings), and §3.1 to §3.4 the management API (the wire enum, the value in force and whether the operator set it, the read-back against an older node, read-only on the dashboards). Under tick timing the sim never tells a router its link speed today, so a LoRa link is `bulk` there and `normal` under arrival timing.
