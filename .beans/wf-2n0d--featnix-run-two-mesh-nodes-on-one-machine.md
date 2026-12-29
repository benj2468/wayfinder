---
# wf-2n0d
title: 'feat(nix): run two mesh nodes on one machine, so it can route between them'
status: todo
type: feature
priority: normal
tags:
    - area::infra
    - effort::M
    - agent::infra
created_at: 2026-12-25T00:54:02Z
updated_at: 2026-12-28T03:35:56Z
---

🤖 Part of design 65; build it once that is merged.

`nix/modules/wayfinder.nix` defines one `systemd.services.wayfinder`. A router between two meshes needs two nodes, each with its own config, identity, state directory and management port, plus `net.ipv4.ip_forward`. Test with a NixOS VM test: two meshes, one router, a ping across.
