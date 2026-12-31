---
# wf-ogmi
title: 'feat(routing): let an ogm carry its sender''s interval, for neighbours on different schedules'
status: draft
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-24T00:40:00Z
updated_at: 2026-12-31T13:54:00Z
---

🤖 **routing-engineer**: from Ben's comment on PR #519, that a neighbour may be configured with a different OGM schedule. Needs a design: it is a wire change.

A node learns a neighbour's schedule only from the gaps it hears, and caps its guess at its own `i_max`. Measured in design 62 §7, with our `i_max` at 32 s and 20% loss: new links that lose their route fall to 1.8% for a 32 s neighbour, but only to 17% for a 128 s one. Design 52's "quiet" rule for links uses our own `i_max` as well.

If the OGM said how long until its sender's next one, or its current interval and `i_max`, the wait would be exact. `BatmanOgmPacket` has a `reserved` byte, sent as 0, that could hold two 4-bit exponents; 0 would mean "not said". To settle: a relayed OGM carries the originator's schedule, whether the signature covers the byte, and how an interface-specific schedule reads after a relay.
