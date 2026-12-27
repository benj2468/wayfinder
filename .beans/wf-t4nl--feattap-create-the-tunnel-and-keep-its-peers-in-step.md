---
# wf-t4nl
title: 'feat(tap): create the tunnel and keep its peers in step with the mesh'
status: todo
type: feature
priority: high
tags:
    - area::auth
    - effort::L
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T00:55:00Z
parent: wf-w1rg
---

🤖 Design 70 §3.1 to §3.4 and §7. Built in PR #606.

`local_egress.wireguard` makes `wfe0`, gives each node an address computed from its key, and adds or removes peers as members join, leave or are revoked. Off by default.

Done when:

- two nodes enrol and reach each other through the tunnel, and a relay's capture holds no plain text
- revoking a node stops its tunnel
- a certificate without a verified advert adds no peer
- a node restarted with its clock behind gets its tunnel back by itself
