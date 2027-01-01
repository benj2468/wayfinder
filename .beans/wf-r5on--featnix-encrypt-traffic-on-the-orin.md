---
# wf-r5on
title: 'feat(nix): encrypt traffic on the orin'
status: in-progress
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

## Progress

Done:

- `nix/machines/orin-nano` uses a TAP egress (`wayfinder0`). `bridge-tap.sh` puts it in `br0` with the Ethernet port after each start of the node, gives `br0` the node's mesh MAC so the Orin's own unicast is sealed end to end, and moves the computed address to `br0`.
- The installed system (`system.nix`) has `encryption: {mode: check}` and an `auth` block. The live installer has neither.
- The bridge drops mesh traffic to SSH, the dashboard and dnsmasq, tagged frames, and router
  advertisements and redirects, none of which RawL2Egress let through to the host. The management
  API (7700, authenticated) is now reachable from the mesh. The cable keeps SSH.
- The bridge drops a frame that arrives on any other port with the node's MAC or a computed source
  address, so a machine on the cable cannot send sealed traffic as the Orin.
- `bridge-tap-test.sh` checks these rules in a network namespace (`unshare -rnm`), and CI's
  `lint-nix` job runs it.
- `nix eval` and `nix build --dry-run` of both Orin configurations pass.

Before deploying: the installed node does not start until `node.cert`, `anchor` and `identity.seed` are in `/var/lib/wayfinder`, since encryption refuses a node with no certificate. The Orin has no `runtime_state_path`, so an enrollment over the management API would not have survived a restart either.

Left (hardware freeze, nothing built or run on the board):

- unicast through a relay that cannot read it, shown with the Orin
- a machine behind the port reached under `check`: the mesh-to-machine direction looks broken in the router, see the bug filed with this change
- the Orin in a strict mesh
- whether the Jetson kernel has nftables' bridge family. Without it the node's start fails and the TAP is never bridged.
