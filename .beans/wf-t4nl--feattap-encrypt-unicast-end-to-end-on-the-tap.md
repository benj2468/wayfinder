---
# wf-t4nl
title: 'feat(tap): encrypt unicast end to end on the tap'
status: todo
type: feature
priority: high
tags:
    - area::auth
    - effort::L
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T06:20:00Z
parent: wf-w1rg
blocked_by:
    - wf-k9rv
---

🤖 Design 70 §3.2 and §3.6. `wayfinder-tap` seals each unicast frame for the member that owns its destination MAC, with `gotatun-noise`, on the interface it already has. A trial worked: the patch is in `design-70/one-interface/` at commit `9158c006` on `claude/project-thread-le752i`.

The WireGuard key is the node-signed one from wf-70hk, not the certificate's.

From PR #606, reuse the member tracking, the clock rule, the computed address, the router and key accessors and the NixOS test.

Done when:

- IPv4, IPv6 and a non-IP frame cross a relay that cannot read them
- a plain unicast frame from the mesh is refused, and nothing leaves plain in `strict`
- a frame whose `src` is not the session's peer or one of its clients, or whose `dst` is not this node or one of its clients, is dropped and counted
- revoking a member ends its session, and a member whose clock went back recovers
- an address belongs to the first member that claimed it, and another's claim raises an alarm. A claim ends, and is limited, as §3.6 says
- a computed IPv6 address is answered locally and cannot be taken
- the parser of sealed frames has a fuzz target
- it runs on an x86 CPU without SSE4.1, which needs `chacha20` 0.10.2 or later
- a whole node has run on 64-bit ARM. So far only the library has, emulated
