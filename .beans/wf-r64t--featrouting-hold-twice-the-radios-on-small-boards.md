---
# wf-r64t
title: 'feat(routing): hold twice the radios on small boards'
status: todo
type: feature
priority: normal
tags:
    - area::routing
created_at: 2026-12-24T22:20:00Z
updated_at: 2026-12-24T22:20:00Z
---

🤖 **routing-engineer**: builds design 64, once Ben has merged it. One PR per step:

- [ ] A `neighbors` capacity for the keep-alive, proof, challenge, link-symmetry and broadcast tables. Boards keep today's numbers, so nothing changes.
- [ ] Three paths per originator instead of four. After #563, which keeps the best paths rather than the first.
- [ ] `originators: 64` on the nRF and ESP boards, `32` on the STM32F411.
- [ ] `originators: 32` on the WL55, after Rust 1.101 (#556): on 1.96 it fails the stack gate.

Measured cost of all of it: +1,536 B of RAM on the STM32 boards, +3,072 B on the nRF52840 and ESP32-C6.
