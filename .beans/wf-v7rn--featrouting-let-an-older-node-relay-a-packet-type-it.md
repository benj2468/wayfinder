---
# wf-v7rn
title: 'feat(routing): let an older node relay a packet type it does not know'
status: draft
type: feature
priority: high
tags:
    - area::routing
created_at: 2026-12-22T14:30:00Z
updated_at: 2026-12-22T14:30:00Z
---

🤖 **routing-engineer**: from Ben's question on #471.

A node drops packet types it does not know, so a new routed type works only where every node on the path has been upgraded. design 59 (`docs/design/59-relayable-packet-types.md`) reserves types `0x40` to `0x7f` for packets that start with a destination and a hop limit, which any node can relay without knowing the type.

Waits for design 59's acceptance. It should ship before the first new routed types, design 46's four (wf-hkix), because it helps only nodes built after it.

Designs 46 and 53 both claim type `0x0f`; design 59 §7 says how to settle it.
