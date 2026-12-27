---
# wf-g3sx
title: 'feat(api): report the tunnel''s status, with a cli command'
status: todo
type: feature
priority: normal
tags:
    - area::mgmt
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T00:55:00Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §7. `GetWireGuardStatus` returns this node's tunnel address and each peer's MAC, address, last handshake and bytes each way. `wayfinderctl wireguard` prints it. Without it, an operator has to run `wg show` on the node to learn the address that programs must use.

It is host state, so it lives in the daemon, not in `CentralRouter`. It never returns a private key. A node with no tunnel says so.
