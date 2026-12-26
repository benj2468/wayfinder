---
# wf-qqos
title: 'feat(routing): keep several gateways live between joined meshes'
status: draft
type: feature
priority: normal
tags:
    - area::routing
    - effort::L
created_at: 2026-12-25T19:12:41Z
updated_at: 2026-12-25T19:12:41Z
---

🤖 Follow-up design to design 65 (§7.2). Needs a design doc before any code.

Design 65 joins small meshes with Linux IP routers, at least two per border, and VRRP keeps one of them active for each gateway address. Ben is concerned that the routers on a border are a single point of failure. Two things are left open:

1. **Several routers active at once, chosen by Wayfinder.** Today the standby carries nothing until the active router is declared dead: traffic resumed after 3.0 to 3.2 s with real `keepalived` (design 65 §2), and only 25% of cross-border packets arrived in the first 5 s in the simulator (§4.3).
2. **Routers on boards.** Boards relay by MAC address and have no IP host behind them, so a border needs Linux machines. If all of them die, traffic across that border stops.

The design should compare at least:

- Several gateway addresses, or a routing protocol (Babel, OSPF) on the hosts, with no change to Wayfinder.
- Routers announcing themselves in the mesh, so each node picks the best one it can reach and moves when its route goes. This changes the wire format, so it has to say how old and new nodes mix.
- What a board would need to forward between two meshes: two radios, two route tables in its memory, and either an IP stack or a rule for forwarding without one.

It should measure delivery in the first 5 s after a router dies against §4.3's figures, and keep each mesh's adverts out of the other, which is what keeps the meshes small.

## Update, 2026-12-25

- **Boards will not be routers.** Ben: "let's stick to Linux nodes being gateways here." Point 2 and the last comparison above are dropped.
- **Design 67** (`docs/design/67-several-live-gateways.md`) covers point 1: every gateway live, each node picks, and no election. Build it in the order of its section 10.
- **Still owed:** delivery in the first 5 s on design 65's border, against its section 4.3.
