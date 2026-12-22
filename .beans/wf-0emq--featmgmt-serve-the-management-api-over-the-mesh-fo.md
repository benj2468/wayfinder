---
# wf-0emq
title: 'feat(mgmt): serve the management api over the mesh for nodes with no management port'
status: todo
type: feature
priority: low
tags:
    - area::mgmt
created_at: 2026-12-20T00:44:03Z
updated_at: 2026-12-20T00:44:03Z
---

The two STM32 LoRa relays (bins/wayfinder-stm32f411, bins/wayfinder-wl55jc) have no management port, so they cannot be managed or have their logs read at all. Ben (PR #401) suggested serving the management API over the mesh for such nodes, which would make them reachable through a neighbour. Needs a design doc first: framing over the mesh, auth (the existing access tiers over a non-TLS carrier), and whether it fits the WL55's 256 KB flash / 64 KB RAM. Raised in #401; out of that PR's scope.
