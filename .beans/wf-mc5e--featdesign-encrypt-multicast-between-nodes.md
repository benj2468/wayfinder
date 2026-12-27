---
# wf-mc5e
title: 'feat(design): encrypt multicast between nodes'
status: draft
type: feature
priority: normal
tags:
    - area::auth
    - effort::L
created_at: 2026-12-27T01:00:00Z
updated_at: 2026-12-27T01:30:00Z
blocked_by:
    - wf-b7rd
---

🤖 Ben, reviewing design 70 (2026-12-27): "I would like to support some form of encrypted multicast." Design 70 encrypts it hop by hop, so relays outside the group can still read it. This bean closes that.

Design 70 §3.4's direction: use the same sender keys end to end. A sender gives its group key only to nodes that announced they joined, and relays pass the frame on unopened. One transmission for all.

The design must say, with airtime first:

- the cost of handing a key to each member over several hops, against sending each member its own copy, by group size
- when a key changes, since a leaving or revoked member still holds it
- what happens to a member that was offline when it changed
- what mDNS and ROS 2 discovery do, whose groups everyone joins
