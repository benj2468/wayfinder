---
# wf-i0bt
title: 'fix(routing): a node enrolled on a quiet mesh waits up to i_max to announce itself'
status: in-progress
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-28T01:47:00Z
updated_at: 2026-12-28T01:47:00Z
---

🤖 **routing-engineer**: found by reading `set_auth` against `BatmanEngine::reset`.

A node that waits to be enrolled (`require_auth`, no certificate) is silent, but its OGM schedule still backs off to `i_max` (32 s by default). `CentralRouter::set_auth` says that the engine reset "latches a topology change, so the node re-announces promptly". It does not: `BatmanEngine::reset` leaves the schedule alone on purpose. So after enrolment nobody knows the node until its old schedule fires, or until it hears a neighbour that is just as quiet.

**Measured** on two nodes on one link, default schedule, enrolled at ten instants after 10 minutes of quiet: 5.1 to 21.1 s from enrolment to routes both ways.

`apply_runtime_link_features` has the same fault. The schedule backs off while `tx_ogm` is off, so turning it on takes 12.0 to 29.9 s to show at a neighbour.
