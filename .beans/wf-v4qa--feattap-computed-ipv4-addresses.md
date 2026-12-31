---
# wf-v4qa
title: 'feat(tap): computed ipv4 addresses'
status: todo
type: feature
priority: normal
tags:
    - agent::security
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:58Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §3.6. Give each node an IPv4 address with 22 bits computed from its key, in a range the operator can set, so that IPv4 programs also have an address no other member can take.

Two nodes can get the same one (about 1 mesh in 8,500 at 32 nodes), so the authority refuses to enrol a node whose 22 bits are taken, and that node makes a new key. The certificate does not change and nothing is added on the air.
