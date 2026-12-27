---
# wf-k9rv
title: 'security(auth): review using the certificate''s key for wireguard'
status: todo
type: task
priority: high
tags:
    - area::auth
    - effort::S
    - type::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T00:55:00Z
parent: wf-w1rg
---

🤖 Design 70 §3.1. One X25519 key now serves two protocols: our per-hop tags and WireGuard. The Noise specification, which WireGuard is built on, advises against that (§14), and nobody independent has checked our case.

Check that neither protocol's output helps against the other. Write the answer into §3.1.

If it does not hold, the tunnel needs its own key in the certificate: 32 bytes more in every full certificate, so more airtime, and every node updated together. That is cheaper to change before anyone uses the tunnel.
