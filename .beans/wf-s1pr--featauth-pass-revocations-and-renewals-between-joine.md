---
# wf-s1pr
title: 'feat(auth): pass revocations and renewals between joined meshes that share a provider'
status: draft
type: feature
priority: normal
tags:
    - area::auth
    - effort::M
    - type::security
created_at: 2026-12-25T15:35:00Z
updated_at: 2026-12-25T15:35:00Z
---

🤖 Part of design 65.

Meshes joined by IP routers can share one provider (root key and mesh id) when they cannot hear each other. Two things the provider does travel only as mesh control frames, which an IP router does not forward:

1. **Revocations.** `RevokeNode` floods the signed record through the provider's own mesh. In the simulator (`design-65/shared.py` on `claude/project-thread-9jda7c`) no node of the other mesh learned of it, so a revoked radio is still accepted there until its certificate expires. No management request installs a signed record on another node.
2. **Renewals over the mesh** (design 24). A board renews by sending `RenewReq` to the provider's MAC, so a board in another mesh has no path to it and its certificate lapses. Read in the code, not run. Linux nodes renew over IP and are not affected.

One option is for the router, which has a node in each mesh, to fetch signed records from the provider over IP and flood them in its other mesh, and to carry a board's renewal to the provider over IP. Records are signed by the root, so the router needs no new trust for the first.

Until then, a mesh with boards needs its own provider, and short certificates limit how long a revoked radio stays accepted.
