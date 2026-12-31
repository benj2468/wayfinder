---
# wf-r5on
title: 'feat(nix): encrypt traffic on the orin'
status: todo
type: feature
priority: normal
tags:
    - effort::M
    - agent::infra
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:58Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
    - wf-b7rd
---

🤖 Ben, 2026-12-27: the Jetsons will run NixOS. Design 70 needs no kernel module. But `nix/machines/orin-nano` uses `RawL2Egress`, which joins its Ethernet port to the mesh, and design 70 seals end to end only on a TAP. Traffic through that port gets the hop-by-hop half only, and a `RawL2Egress` node cannot take part in a `strict` mesh.

Ben, 2026-12-30: switch the Orin to a TAP, bridged with its Ethernet port, instead of `RawL2Egress`. The Orin's own traffic is then end to end. Machines behind its port are not: nothing tracks which node a machine is behind, so under `strict` their unicast is dropped, and under `check` it goes plain. wf-cl1m designs that.

Done when:

- `nix/machines/orin-nano` uses a TAP egress, and its Ethernet port is bridged to it
- unicast between the Orin and another TAP node crosses a relay that cannot read it
- a machine behind the Orin's port is reached under `check` and counted as plain, until wf-cl1m
- the Orin takes part in a `strict` mesh, tested on the board
