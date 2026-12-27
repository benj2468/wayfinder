---
# wf-w1rg
title: 'feat(tap): set up wireguard between nodes from the mesh''s own keys'
status: todo
type: epic
priority: high
tags:
    - area::auth
    - effort::L
created_at: 2026-12-26T23:45:00Z
updated_at: 2026-12-27T00:55:00Z
---

🤖 Ben asked for this as the next step (2026-12-26). Design 70.

`wayfinder-tap` sets up the kernel's WireGuard between members, from the certificates they already hold. Off by default.

The work is in this bean's children. `wf-t4nl` comes first and the rest build on it. Do `wf-k9rv` (the key review) and `wf-h7sq` (short headers) before anyone relies on the tunnel, because either can change what both ends must agree on. Encrypted multicast is separate: `wf-mc5e`.
