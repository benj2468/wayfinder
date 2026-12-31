---
# wf-d71o
title: 'feat(auth): let boards renew when their mesh''s provider is behind an ip router'
status: draft
type: feature
priority: normal
tags:
    - effort::M
    - agent::security
created_at: 2026-12-25T19:12:41Z
updated_at: 2026-12-31T13:54:00Z
---

🤖 Split from `wf-s1pr`; part of design 65.

A board renews over the mesh (design 24): it sends `RenewReq` to the provider's MAC. An IP router does not forward mesh control frames, so a board in a joined mesh without its own provider cannot renew, and its certificate lapses. Read in the code, not run. Linux nodes renew over IP and are not affected.

One option is for the router, which has a node in each mesh, to carry a board's renewal to the provider over IP. How much the router then has to be trusted needs settling first.

Until then, a mesh with boards needs its own provider, mesh id and root key, which is design 65's default.
