---
# wf-21
title: 'fix(wayfinder-driver): UdpMultiLink silently ignores an IPv4 multicast discovery_addr'
status: completed
type: bug
priority: high
tags:
    - 'area::driver'
    - 'effort::S'
created_at: 2026-09-28T04:40:22Z
updated_at: 2026-09-28T04:40:24Z
---

> Imported from GitLab wf-19, opened 2026-08-27, closed 2026-08-30.

## Summary

`build_udp_multi_link` (`libs/wayfinder-driver/src/net.rs:255-273`) handles an
IPv6 multicast `discovery_addr` by joining the group, but any IPv4
`discovery_addr` falls into `Some(SocketAddr::V4(_)) => socket.set_broadcast(true)`
— there is no `join_multicast_v4` anywhere in the tree (`grep -rn
"join_multicast"` returns exactly one hit, the v6 one).

So configuring an IPv4 **multicast** group — `239.0.0.1:9999`, the most natural
thing an operator would write — silently produces a link that:

- transmits (with default multicast TTL 1 and no `IP_MULTICAST_IF`, so possibly
  out the wrong NIC), and
- **never receives**, because the socket never joined the group.

Nothing rejects it either: the only `UdpMulti` validation in
`bins/wayfinder-tap/src/main.rs:369` checks that `multicast_interface` isn't set
without a `discovery_addr`. The result is a link that comes up cleanly, logs
nothing, and carries no traffic in one direction.

## What's needed

- [ ] `join_multicast_v4` when `discovery_addr` is an IPv4 multicast address,
      with `IP_MULTICAST_IF` and an explicit TTL — mirroring the v6 arm, which
      already requires `multicast_interface` for the same scoping reason.
- [ ] Make `multicast_interface` required for IPv4 multicast too (it is
      currently rejected as "meaningless" only when `discovery_addr` is absent).
- [ ] Either that, or **reject** an IPv4 multicast `discovery_addr` at startup
      with a message pointing at broadcast. Silently half-working is the one
      outcome to rule out.
- [ ] Update `LinkTransport::UdpMulti`'s doc comment in
      `libs/wayfinder/src/config.rs:73`, which today says "an IPv4 broadcast
      address ... or an IPv6 multicast group" — accurate about intent, but it
      does not tell the operator that IPv4 multicast will be accepted and then
      not work.

## Relationship to wf-13

This is the concrete, actionable half of wf-13. The other half of that issue —
using IGMP membership to pick fan-out targets — is already implemented one layer
up: `CentralRouter::mcast_plan` returns `McastPlan::Unicast` and
`mcast_targets` lists the interested originators, which
`wayfinder-driver/src/driver.rs:959` sends individually toward each one's next
hop. The link only ever fans out for a genuinely broadcast destination (OGMs,
ARP) or a `McastPlan::Flood` that exceeded the fan-out limit by design.

---

_Migrated from GitHub issue [#21](https://github.com/benj2468/wayfinder/issues/21), opened by benj2468._
