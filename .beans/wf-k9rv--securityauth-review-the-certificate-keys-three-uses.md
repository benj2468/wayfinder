---
# wf-k9rv
title: 'security(auth): review the certificate key''s three uses'
status: todo
type: task
priority: high
tags:
    - area::auth
    - effort::S
    - type::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T01:30:00Z
parent: wf-w1rg
---

🤖 Design 70 §6. One X25519 key makes our per-hop tags, wraps broadcast sender keys and is the WireGuard key. The Noise specification advises against that (§14), and nobody independent has checked our case.

Check that no use's output helps against another, and write the answer into §6. If it does not hold, encryption needs its own key in the certificate: 32 bytes more in every full certificate, and every node updated together. That is cheap to change only before anyone uses it.
