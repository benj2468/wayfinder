---
# wf-k9rv
title: 'docs(design): review the separation of the node''s keys'
status: todo
type: task
priority: high
tags:
    - effort::S
    - type::security
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:57Z
parent: wf-w1rg
---

🤖 Design 70 §6. WireGuard now gets its own key, signed by the node (wf-70hk), so the certificate's X25519 key is no longer shared with WireGuard. What is left to check:

- the Ed25519 identity key signs adverts, renewals and now WireGuard's key. The new domain prefix must not be the start of any other message it signs
- design 27 uses the certificate's X25519 key for per-hop tags and for wrapping sender keys, under separate labels. Check that neither output helps against the other

The author writes the argument, and the principal engineer checks it in review before wf-70hk merges. Whether an outside cryptographer also checks it is Ben's choice (design 70 §6). Write the answer into §6.
