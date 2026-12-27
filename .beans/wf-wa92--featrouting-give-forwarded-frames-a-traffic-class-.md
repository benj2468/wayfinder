---
# wf-wa92
title: 'feat(routing): give forwarded frames a traffic class so bulk data cannot starve control traffic'
status: draft
type: epic
priority: normal
tags:
    - agent::routing
    - area::routing
created_at: 2026-12-21T20:30:00Z
updated_at: 2026-12-27T20:08:19Z
---

🤖 Filed at Ben's request from a read of the DARPA SubT communications workshop slides (IROS 2022, resources at https://iros2022-subt-comm.soe.ucsc.edu/resources/). Status `draft` because it needs a design doc.

**What the field teams found.** Every team that presented ended up building traffic priority and rate limiting above its radios, because sending everything saturated a mesh of roughly 10 Mbit/s:

- CoSTAR: three data classes (critical detections, key partial maps, time-sensitive telecommands), a per-topic token bucket, selective-repeat ARQ. Their lessons: asking subsystems to send less is hard to enforce, and adaptive per-topic limits stayed unsolved.
- Team Explorer: token-bucket flow control on every robot, its rate set from distance to base and the number of robots.
- MARBLE: replaced a multi-master bridge with their own UDP layer, mainly to get prioritization; FPV video ran at the lowest priority, 1 Hz.
- CTU-CRAS-NORLAB: dumping all data saturated the network, so their database capped bandwidth on an 8 Mbit/s shared radio. Their sub-GHz breadcrumb network carried about 1 kbit/s.
- The workshop's own takeaway: optimize data for the network, not the reverse; use prioritization and rate limiting.

**Where Wayfinder is.** DSCP is not read (Ben, 2026-12-21), and I found no priority, queue class or per-source rate limit in the forwarding path (`libs/wayfinder`, `libs/wayfinder-server`, `libs/wayfinder-driver-core` on `main` at `96bf618`). Bridging frames unchanged is the point of L2, but it means a camera stream and a command share the same treatment, and on a LoRa or ESP-NOW segment one bulk flow can take all the airtime.

**What a design should answer.**

1. Where a frame's class comes from: 802.1p PCP in a VLAN tag, DSCP read through the bridge, a per-host policy set over the management API, or all of them in a fixed order.
2. What a class does at a node: strict-priority queues, weighted shares, or only a drop order when a link is full. What the `no_std` core can hold within design 37's footprint, and what stays in the host driver.
3. Per-link admission: which classes a link carries at all, so a 1 kbit/s link carries control and alarms but not video, without hand-building that per link. `LinkFeatures` gates OGM, data and keep-alive today, not classes.
4. Rate limits: a per-source token bucket at the node where a host enters the mesh, so a misbehaving host is capped once rather than at every hop.
5. What applications see: per-class queue depth and drops in the telemetry API, so an app can back off the way CoSTAR's robots returned to comms when a queue grew.
6. How to measure it: a sim scenario with a bulk stream and a low-rate command stream crossing the same relay, reporting command latency and delivery with and without classes.

Out of scope: store-and-forward and data mules. The teams built those above the mesh, and they fit there.

Related: wf-14 (per-link runtime configuration).

**Next step:** the design doc, answering the questions above. It is assigned to the routing-engineer through the `agent::routing` tag. wf-166 comes first.

## Design

Proposed in `docs/design/72-traffic-classes.md`. Once it is merged, build it in the order of its §9: `wf-zhgu`, `wf-uig8`, `wf-lizb`, `wf-ojcq`, `wf-63u1`. `wf-l387` was left out.
