---
# wf-7m5g
title: 'feat(routing): end-to-end delivery reports (design 46)'
status: in-progress
type: epic
priority: high
tags:
    - type::security
    - agent::routing
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-31T13:53:56Z
---

A source learns what share of its data arrived, per destination and first hop, from evidence a relay cannot forge. Accepted with every recommendation in §9 (Ben, 2026-12-22): `docs/design/46-end-to-end-delivery-reports.md`.

The children are §9.4's PRs. A and T come first and are independent. B needs both. C, D and E need only A; F needs E; G needs F. A project thread of Ben's is building A and T, so check for an open PR before taking one.
