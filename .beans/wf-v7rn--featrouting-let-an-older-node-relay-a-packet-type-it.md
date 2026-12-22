---
# wf-v7rn
title: 'feat(routing): let an older node relay a packet type it does not know'
status: draft
type: feature
priority: normal
tags:
    - area::routing
created_at: 2026-12-22T14:30:00Z
updated_at: 2026-12-22T14:30:00Z
---

🤖 **routing-engineer**: from Ben's question on #471.

A node drops packet types it does not know, so a new routed type works only where every node on the path has been upgraded. Design 54 (`docs/design/54-relayable-packet-types.md`) reserves types `0x40` to `0x7f` for packets that start with a destination and a hop limit, which any node can relay without knowing the type.

Waits for design 54's acceptance and for #471. It should ship before the first new routed type (design 46 plans four), because it helps only nodes built after it.

Designs 46 and 53 both claim type `0x0f`; design 54 §7 says how to settle it.
