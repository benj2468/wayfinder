---
# wf-w1rg
title: 'feat(tap): set up wireguard between nodes from the mesh''s own keys'
status: todo
type: feature
priority: high
tags:
    - area::auth
    - effort::L
created_at: 2026-12-26T23:45:00Z
updated_at: 2026-12-26T23:45:00Z
---

🤖 Ben asked for this as the next step (2026-12-26). Design 70.

`wayfinder-tap` sets up the kernel's WireGuard between members, from the certificates they already hold. Off by default.

## Todo

- [x] Addresses, peer set, kernel set-up, the setting, the clock rule (design 70 §8, PR 1)
- [ ] Short headers (PR 2)
- [ ] Status request, CLI, dashboard, container files, website text (PR 3)
- [ ] IPv4 tunnel addresses, with the authority refusing a taken one (PR 4)
