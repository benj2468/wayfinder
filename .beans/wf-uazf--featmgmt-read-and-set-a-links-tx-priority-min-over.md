---
# wf-uazf
title: 'feat(mgmt): read and set a link''s tx_priority_min over the management api and from the sim'
status: todo
type: feature
priority: normal
tags:
    - area::mgmt
    - area::sim
created_at: 2026-12-30T23:58:49Z
updated_at: 2026-12-30T23:58:49Z
---

Design 72 §3.2's `tx_priority_min` is now in `LinkFeatures` (YAML config only). The management API's link features (`wayfinder-server` adapter, the protos, `wayfinderctl link`, TUI/web) neither show nor set it, and `wayfinder-py`'s `PyLinkFeatures` always passes `None` (`libs/wayfinder-py/src/types.rs`). A runtime `SetLinkFeatures` keeps whatever the config set. Show the resolved value (`CentralRouter::tx_priority_min`, which applies the speed default), and let both be set.
