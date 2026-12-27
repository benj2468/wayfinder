---
# wf-r5on
title: 'feat(nix): run the tunnel on the orin'
status: draft
type: feature
priority: normal
tags:
    - area::infra
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T00:55:00Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Ben, 2026-12-27: the Jetsons will run NixOS. Two things stand between our Orin image and the tunnel:

- **The kernel.** Our image did not turn WireGuard on. PR #606 does.
- **The TAP.** The tunnel runs over a TAP. `nix/machines/orin-nano` has none: it uses `RawL2Egress`, which joins its Ethernet port to the mesh. Either the image gets a TAP bridged with that port, or the design learns to work without one.

Done when a flashed Orin reaches another node through the tunnel. Needs the board.
