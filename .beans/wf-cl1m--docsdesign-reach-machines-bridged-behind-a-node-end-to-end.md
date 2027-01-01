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

`docs/design/78-machines-behind-a-bridged-port.md`, status Proposed: it awaits Ben's review, and
merging accepts its §8. No code. Building it is wf-f9l1.

It answers the bean: no separate announcement (a sealed frame claims, a broadcast hints), only a
certificate with a new bridge flag may claim, first claim holds and ends after 10 minutes of silence,
32 claims for each bridge node and 1,024 in all, and no new message. A machine's MACs are sealed
inside the frame (14 bytes more than a node's own), and machines' addresses have a table of their own.

Found on the way (read from the code, not run): such a machine's unicast does not arrive today even
in plain. See design 78 §1.
