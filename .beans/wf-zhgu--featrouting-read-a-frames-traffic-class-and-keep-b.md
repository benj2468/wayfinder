---
# wf-zhgu
title: 'feat(routing): read a frame''s traffic class and keep bulk off slow links'
status: completed
type: feature
priority: normal
tags:
    - area::routing
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-31T06:41:25Z
parent: wf-wa92
---

Step 1 of design 72 (§3.1, §3.2, §3.4). In `libs/wayfinder`: `TrafficClass` and `TrafficClass::of`, which reads it from an outgoing mesh packet by the table in §3.1 (new file `src/class.rs`), the `tx_priority_min` link feature (`bulk`, `normal` or `urgent`; unset means `normal` on a `Slow` link and `bulk` elsewhere), the gate in `link_may_tx` and `handle_local`, bulk sent untracked, and a drop count for each class on each interface with its accessor. `TrafficClass::of` returns the class and `always_passes`, and the gate takes both: the class alone cannot tell a relayed ARP request, which is normal and must pass, from any other relayed broadcast. In `libs/wayfinder-driver-core`, `plan_dispatch` and `flush_mcast_groups` pass them (a merged multicast is not checked again in `plan_dispatch`).

A relayed `Bcast`, `CertReq` or `CertReply` is at most normal, whatever its mark, because `required_proof` asks nothing of it. The first tests include a forged broadcast marked EF and a forged `CertReq`, both normal at a relay.

Routing frames, ARP, IPv6 neighbour discovery, `CertReq` and `CertReply` pass whatever the minimum. The first tests include a relayed ARP request and a relayed `CertReq` on a link set to `urgent`, both sent, and an unmarked frame there, refused, also when it is a multicast that would be merged.

The first tests also go through all 64 DSCP values and all 8 VLAN priorities. A VLAN priority of 0 falls back to the DSCP.

Boards get this step only. Cross-compile, `just stack-budget`, quote flash and RAM for the WL55. `just bench-alloc` and `just bench-against main`, since every sent frame is classified.

## Summary of Changes

Built over three PRs: #674 (`TrafficClass`, `TrafficClass::of`), #682 (`tx_priority_min`, the gate, untracked bulk) and the last one, which adds the drop count of each class on each interface:

- `CentralRouter::record_gated` (`libs/wayfinder/src/lib.rs`) counts a frame the link's lowest class held back, and `CentralRouter::interface_class_drops` reads it as `load::ClassDrops { bulk, normal }`.
- Called on every target through `plan_dispatch` (`libs/wayfinder-driver-core/src/lib.rs`, both `Egress::Auto` arms), which the tokio, embedded and tick shells all dispatch through, and from `CentralRouter::handle_local` for a frame that names its interface.
- Not yet read over the management API: that is `wf-lizb`.
