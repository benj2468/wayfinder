---
# wf-2n0d
title: 'feat(nix): run two mesh nodes on one machine, so it can route between them'
status: completed
type: feature
priority: normal
tags:
    - area::infra
    - effort::M
    - agent::infra
created_at: 2026-12-25T00:54:02Z
updated_at: 2026-12-28T09:31:07Z
---

🤖 Part of design 65; build it once that is merged.

`nix/modules/wayfinder.nix` defines one `systemd.services.wayfinder`. A router between two meshes needs two nodes, each with its own config, identity, state directory and management port, plus `net.ipv4.ip_forward`. Test with a NixOS VM test: two meshes, one router, a ping across.

## Summary of Changes

- `services.wayfinder.extraNodes.<name>` in `nix/modules/wayfinder.nix` runs another node beside the first, as the service `wayfinder-node-<name>` with its own config, identity, state directory and management port.
- `net.ipv4.ip_forward` stays the machine's own setting, because it makes the machine forward between all its interfaces. The option's description says to set it.
- `nix/tests/mesh-router.nix` (`nix build .#wayfinder-mesh-router`) has two meshes and one router, and pings across. CI runs it on `main` with the other NixOS tests.
