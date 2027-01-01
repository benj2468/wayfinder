---
# wf-ucl3
title: 'fix(routing): a member cannot reach a machine behind a bridged node'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T16:33:47Z
updated_at: 2027-01-01T16:33:47Z
---

Found while doing wf-r5on, by reading the code; not reproduced.

Design 70 §3.2 and wf-r5on expect a machine behind the Orin's bridged port to be reached under `check`. The mesh-to-machine direction looks dropped: a node with no route addresses the link frame to the destination MAC itself (`resolve_next_hop`, libs/wayfinder/src/lib.rs), and the bridging node drops a unicast whose link `dst` is not its own ("unicast addressed to another hop", same file, before delivery). A BATMAN unicast naming an unknown `dest` is dropped by `handle_unicast` too. The old RawL2Egress setup had the same rule.

First step: a wayfinder-test case with a host MAC behind a node's egress, marked known_bug with this bean. Related: wf-cl1m.
