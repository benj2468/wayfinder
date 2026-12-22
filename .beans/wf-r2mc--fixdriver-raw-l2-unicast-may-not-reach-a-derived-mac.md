---
# wf-r2mc
title: 'fix(driver): raw l2 may lose unicast on a real card, whose address is not the node''s mesh address'
status: todo
type: bug
priority: normal
tags:
    - area::driver
created_at: 2026-12-22T17:00:00Z
updated_at: 2026-12-22T17:00:00Z
---

🤖 Found by reading the code while writing design 55. **Not reproduced: it needs two machines with real network cards.**

`RawL2Link` (`libs/wayfinder-driver/src/raw.rs`) sends a unicast frame to the neighbour's mesh address. A node with an identity key derives that address from the key (`bins/wayfinder-tap/src/main.rs`, `derived_mac`), so it is not the address of the card. Nothing in the repo puts the card in promiscuous mode or gives it the mesh address.

A real card normally discards unicast frames that are not for its own address. OGMs would still arrive, because they are broadcast, so the neighbour would look healthy while data to it was lost. Container tests would not show this: a `veth` pair has no such filter.

**Check first:** two hosts with raw L2 over an Ethernet switch, `wayfinderctl` ping between them, with and without `ip link set <if> promisc on`.

**If confirmed,** the likely fix is to add the mesh address to the socket's interface with `PACKET_ADD_MEMBERSHIP` (`PACKET_MR_UNICAST`, or `PACKET_MR_PROMISC` where a card refuses it). On Wi-Fi that is not enough: the radio acknowledges only frames for its own address, so the card's address has to be the mesh address.
