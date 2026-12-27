---
# wf-r5on
title: 'feat(nix): encrypt traffic on the orin'
status: draft
type: feature
priority: normal
tags:
    - area::infra
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T01:30:00Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
    - wf-b7rd
---

🤖 Ben, 2026-12-27: the Jetsons will run NixOS. Design 70 needs no kernel module. But `nix/machines/orin-nano` has no TAP: it uses `RawL2Egress`, which joins its Ethernet port to the mesh. Traffic through that port gets the hop-by-hop half only.

To seal it end to end, a node must know which node a machine is behind, and nothing tracks that today. The alternative is a TAP bridged with the port. Choose, then test on the board.
