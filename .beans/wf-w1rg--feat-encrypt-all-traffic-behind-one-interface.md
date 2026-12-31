---
# wf-w1rg
title: 'feat: encrypt all traffic behind one interface'
status: todo
type: epic
priority: high
tags:
    - effort::L
    - agent::security
created_at: 2026-12-26T23:45:00Z
updated_at: 2026-12-31T13:53:56Z
---

🤖 Ben, 2026-12-27: "It's important to me to keep everything behind a single interface, like how tailscale does", and "Broadcasts, since they are broadcasted hop by hop should just be encrypted hop by hop too". Design 70, which uses design 27 for the hop-by-hop half.

The work is in this bean's children, in the order of design 70 §8. `wf-t4nl` (end to end) waits for WireGuard's own key in `wf-70hk`, which waits for the review in `wf-k9rv`; `wf-l5cy` (hop by hop) can start in parallel. Group keys for multicast come after: `wf-mc5e`.
