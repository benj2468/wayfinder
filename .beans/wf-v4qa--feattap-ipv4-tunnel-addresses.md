---
# wf-v4qa
title: 'feat(tap): ipv4 addresses in the tunnel'
status: todo
type: feature
priority: normal
tags:
    - area::auth
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T00:55:00Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §3.2. Programs that only speak IPv4 cannot use the tunnel. Give each node an IPv4 address with 22 bits computed from its key, in a range the operator can set.

Two nodes can get the same address (about 1 mesh in 8,500 at 32 nodes), so the authority refuses to enrol a node whose address is taken, and that node makes a new key. The certificate does not change and nothing is added on the air.

Still to settle: with the range set per node, the authority must compare the 22 bits, not the address.
