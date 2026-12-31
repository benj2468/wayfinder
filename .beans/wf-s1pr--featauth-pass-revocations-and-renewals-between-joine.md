---
# wf-s1pr
title: 'feat(auth): pass revocations between joined meshes that share a provider'
status: draft
type: feature
priority: high
tags:
    - agent::security
    - effort::M
    - type::security
created_at: 2026-12-25T15:35:00Z
updated_at: 2026-12-31T13:53:59Z
---

🤖 Part of design 65.

Design 65's default is a provider, root key and mesh id for each joined mesh. Linux-only meshes may share one under stated conditions, and then a revocation does not reach the whole membership: `RevokeNode` floods the signed record through the provider's own mesh, and an IP router does not forward mesh control frames. No management request installs a signed record on another node.

What that leaves open in the other mesh:

1. **A revoked radio is accepted** until its certificate expires. In the simulator (`design-65/shared.py` on `claude/project-thread-9jda7c`) no node there learned of the revocation. The security review of #573 also ran the carry-over: a radio that arrived 4 minutes after being revoked was routed to by all 4 nodes, and one accepted its data.
2. **A revoked admin certificate or login session still opens the management API** of Linux nodes there, from anywhere that reaches them over IP. The gate checks a client only against the revocations that node holds (`libs/wayfinder-server/src/transport.rs`, `ctx.revoked`). Read in the code, not run.
3. **The wait can be long.** It is the certificate's lifetime, 7 days as our provider is set up but configurable up to 10 years (`MAX_CERT_TTL_SECS`). A node with no usable clock (`Clocked::Unknown`) never sees it expire.

One option is for the router, which has a node in each mesh, to fetch signed records from the provider over IP and flood them in its other mesh. The root signs each record and every node verifies it, so the router needs no new trust.

Until then, share a provider only under design 65 §6's conditions. Board renewals across a router are `wf-d71o`.
