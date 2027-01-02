---
# wf-wqp4
title: 'feat(embedded): keep a link''s runtime features across a board reset'
status: todo
type: feature
priority: low
tags:
    - agent::firmware
created_at: 2027-01-02T08:57:10Z
updated_at: 2027-01-02T08:57:10Z
---

A board takes its link features (tx_data, rx_data, track_data, keep-alive, and design 81's tx_priority_min) from its constants at start (`libs/wayfinder-embedded-driver/src/lib.rs:636`), and nothing persists what `SetConfig` changed (`apply_runtime_link_features` is called only from `libs/wayfinder-server/src/adapter.rs:1899`). So a board an operator set to `tx_priority_min: urgent` over the management API returns to its speed default on reset and sends unmarked traffic across the link again, with no notice. Found while writing design 81 §3.3, which accepts the limit for now. Persist them over `wayfinder-storage` as the identity is, or say why not.
