---
# wf-k3lp
title: 'fix(server): one machine can hold every management connection slot and lock everyone else out'
status: completed
type: bug
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-22T05:00:00Z
updated_at: 2026-12-22T05:00:00Z
---

🤖 **security-engineer**: found by reading the code on a bug hunt for Ben, then reproduced against a real `wayfinder-tap`.

**What happened.** A node holds at most 64 connections that have proved no credential. The TLS handshake has a deadline, but it needs only a key, which anyone can make up. After it, nothing limited how long a peer could stay silent. One machine could therefore open connections at the permitted 2 a second, never authenticate, and keep all 64.

**Reproduced.** One client address, making no effort to hide, filled the cap in 22 s. The operator, on another address and holding the node's own key, was refused from then on, until the client left. The node kept routing.

**Why it matters.** Anyone who can reach the port can stop a node being administered, stop sign-ins, and on a certificate authority stop nodes enrolling, for as long as they like.

## Summary of Changes

- One source address may hold 16 of the 64 slots.
- A peer has 10 s after the handshake to authenticate.
- A connection still holding a slot (enrolling peers and enrolled devices) is dropped after 60 s without a request. Admin, viewer and own-key connections may idle for as long as they like.

**What is left.** Several machines together can still fill the cap: four, at 16 each. An IPv6 host usually has many addresses, and each counts as its own source, here and in the existing rate limits.
