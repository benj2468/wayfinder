---
# wf-x214
title: 'fix(routing): learn which node fronts a non-mesh host, and flood unknown unicast'
status: completed
type: bug
priority: high
tags:
    - agent::routing
created_at: 2027-01-01T23:33:37Z
updated_at: 2027-01-01T23:33:50Z
---

A machine behind a node's bridged port (a laptop on a RawL2Egress NIC, or anything on a Linux bridge the TAP is part of) has a MAC that no node originates. A unicast to it is addressed to the machine's own MAC (resolve_next_hop falls back to Some(dest)), so the bridge node relays it, finds no route and drops it. Broadcasts cross, so ARP looks alive but nothing else arrives. Found in design 78 §1 (PR #738). This holds on plain meshes, not only encrypted ones.

Fix, switch-style and in CentralRouter, so it works on every driver shell:
- learn inner source MAC -> originator from every delivered broadcast (a unicast header names no source node, so only broadcasts teach);
- handle_local addresses a learned host's unicast to the node fronting it, which delivers the inner frame to its host side;
- an unknown unicast (no originator, no neighbour, no learned host) is flooded, as a switch floods one.

Encryption (design 78) layers on top of this: seal the same inner frame, and feed the table only from authenticated frames.

Done when: wayfinder-test shows a host behind one node reached by unicast across a relay, and NixOS test wayfinder-bridged-host pings both ways between a node and a laptop behind another node.

## Summary of Changes

- `libs/wayfinder/src/hosts.rs`: `HostTable`, a fixed 32-entry map of host MAC to the node fronting it, aged after 300 s, oldest evicted when full.
- `CentralRouter` learns from each delivered broadcast (inner source MAC to `orig`). `handle_local` addresses a learned host's unicast to its node and floods an unknown unicast, replacing the `Some(dest)` fallback.
- Tests: table unit tests, three `wayfinder-test` integration tests, and the NixOS test `wayfinder-bridged-host` (in CI's `nixos-tests`).
