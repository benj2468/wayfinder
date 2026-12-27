---
# wf-h7sq
title: 'feat(wireguard): send tunnel packets with short headers'
status: todo
type: feature
priority: high
tags:
    - area::auth
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T00:55:00Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §3.5. Each tunnel packet carries 48 bytes of IPv6 and UDP headers that the receiver can rebuild. `wayfinder-tap` strips them before the mesh and puts them back after. A 49-byte packet then costs 47 extra bytes instead of 95.

Both ends must have this, so it should land before anyone relies on the tunnel.

Done when:

- every WireGuard message type survives the round trip
- a frame that differs in any field is left alone
- the parser has a fuzz target, since it reads remote input
- the NixOS test checks the sizes of captured frames
