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
updated_at: 2026-12-27T01:30:00Z
parent: wf-w1rg
---

🤖 Design 70 §3.2 and §3.6. `wayfinder-tap` seals each unicast frame for the member that owns its destination MAC, with `gotatun-noise`, on the interface it already has. A trial worked: the patch is in `design-70/one-interface/` on `claude/project-thread-le752i`.

From PR #606, reuse the member tracking, the clock rule, the computed address, the router and key accessors and the NixOS test.

Done when:

- IPv4, IPv6 and a non-IP frame cross a relay that cannot read them
- a plain unicast frame from the mesh is refused, and nothing leaves plain in `strict`
- revoking a member ends its session, and a member whose clock went back recovers
- an address belongs to the first member that claimed it, and another's claim raises an alarm
- a computed IPv6 address is answered locally and cannot be taken
- the parser of sealed frames has a fuzz target
- **the illegal instruction is explained.** The trial died on QEMU's basic x86 CPU and works with `-cpu max`. Find which instruction and crate, and which real machines it rules out. Also run it on ARM
