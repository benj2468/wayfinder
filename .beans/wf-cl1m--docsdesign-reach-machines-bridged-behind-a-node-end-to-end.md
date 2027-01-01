---
# wf-cl1m
title: 'docs(design): reach machines bridged behind a node end to end'
status: completed
type: feature
priority: normal
tags:
    - agent::security
created_at: 2026-12-30T16:00:00Z
updated_at: 2027-01-01T15:10:55Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §3.2 seals unicast only for a member's own MAC. A machine bridged behind a node's TAP (the Orin's Ethernet port after wf-r5on) has no member to seal for: nothing on `main` records which node a machine is behind, since a destination with no route is taken to be one hop away (`libs/wayfinder/src/lib.rs:3710`).

The design must say: how a node announces a machine behind it and how that announcement is signed, who may claim a MAC (a member must not be able to announce another's machine, the §3.6 problem one layer down), when a claim ends, the table's size, and the airtime. Until it lands, such machines' unicast is dropped under `strict` and plain under `check`.

## Summary of Changes

Two designs, both status Proposed; merging accepts each one's decisions. No code.

- `docs/design/79-machines-behind-a-node.md` (plain mesh): a machine table in `CentralRouter`,
  learned from traffic, so a machine's unicast is addressed to the node it is behind; an unknown
  unicast is flooded, rate limited; a bridge node names itself in its machines' frames
  (`UnicastFrom`). Building it is wf-41bd.
- `docs/design/78-machines-behind-a-bridged-port.md` (encryption on top): seal the whole Ethernet
  frame, let only the encryptor teach the table a remote machine, a bridge certificate flag, first
  claim holds. Building it is wf-f9l1.

It answers the bean: no announcement (traffic teaches), only a flagged bridge node may claim on an
encrypted mesh, first claim holds and ends after 300 s without a frame from the machine, 1,024
machines and 32 for each node, no idle airtime.

Found on the way, and confirmed by a `wayfinder-test` run: such a machine's unicast does not arrive
today even on a plain mesh (design 79 §1).
