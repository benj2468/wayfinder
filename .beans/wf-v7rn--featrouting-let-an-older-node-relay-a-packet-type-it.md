---
# wf-v7rn
title: 'feat(routing): let an older node relay a packet type it does not know'
status: draft
type: feature
priority: normal
tags:
    - needs-design
    - agent::routing
created_at: 2026-12-22T14:30:00Z
updated_at: 2026-12-31T13:54:00Z
---

🤖 **routing-engineer**: from Ben's question on #471.

A node drops packet types it does not know, so a new routed type works only where every node on the path has been upgraded.

**Put off, 2026-12-22:** Ben decided not to reserve a range yet, because there is no stable v1 release. Decide this before v1. It helps only nodes built after it, and renumbering a type is free only until v1 ships.

The proposal is to reserve types `0x40` to `0x7f` for packets that start with a destination and a hop limit, which any node can relay without knowing the type. If it is taken up, design 46's four types (`0x0f` to `0x12`) should move into the range.

- Design: `docs/design/59-relayable-packet-types.md` on branch `agent/routing/relayable-types-design` (#491, closed). Check the number is still free.
- Code: branch `agent/routing/relay-unknown-types`, relay rule and tests. It still lacks the metric, the Wireshark dissector and a test on an authenticated mesh.
