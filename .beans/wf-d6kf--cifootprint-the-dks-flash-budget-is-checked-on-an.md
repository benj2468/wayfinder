---
# wf-d6kf
title: 'ci(footprint): the DK''s flash budget is checked on an image that cannot take updates'
status: todo
type: task
priority: normal
tags:
    - type::footprint
    - agent::infra
    - area::infra
created_at: 2026-12-22T03:00:00Z
updated_at: 2026-12-28T03:35:56Z
---

🤖 Found while fixing the ESP32's version of this (wf-8a3m).

CI's `build-stack-budget` and `just stack-budget-nrf52840` build the DK without `WAYFINDER_FIRMWARE_KEY`, so the update path is compiled out of the image they measure. Built at 92f17ac0 on stable Rust with `rust-lld`, `--release`:

| | without a key | with a dummy key |
|---|--:|--:|
| flash | 328,144 B | 339,700 B |
| statics | 101,772 B | 102,604 B |
| deepest call chain | 39,180 B | 39,180 B |

The stack gate loses nothing today. The flash budget (369,664 B) is checked against an image 11,556 B smaller than the one that takes updates.

**Done when** both build the DK with a dummy key and the budget is set again from CI's number.
