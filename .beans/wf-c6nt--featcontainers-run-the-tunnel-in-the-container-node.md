---
# wf-c6nt
title: 'feat(containers): run the tunnel in the container node'
status: todo
type: feature
priority: normal
tags:
    - area::infra
    - effort::S
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T00:55:00Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §7. A container uses the host's kernel, so it needs the host's WireGuard module and `net.ipv6.conf.all.disable_ipv6=0`. Set that up in `containers/`, with the tunnel off by default, and check two container nodes reach each other through it.
