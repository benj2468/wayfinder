---
# wf-z3r0
title: 'fix(batman): packets loop on long paths whose tq has reached zero'
status: completed
type: bug
priority: normal
tags:
    - area::routing
    - effort::M
created_at: 2026-12-23T07:00:00Z
updated_at: 2026-12-26T21:29:18Z
---

The hop penalty takes a flat 10 off a TQ of 255, on top of the link's own loss, so on fields of three to seven hops the TQ of a long path often reaches zero. Every path then ties, and the ranking says nothing. In about 57% of the time deep fields spend in loops, a TQ in the loop is at or near zero (wf-l00p, design 47 section 11).

Tried once in the simulator, not kept: a penalty that shrinks as the TQ falls. On top of wf-l00p's rule it adds 0.8 points of working routes on still deep fields (seeds 0-39) but loops more there (0.319% against 0.218%) and on moving ones (0.348% against 0.229%).

A mesh with nodes on both versions would compare TQs from two scales, so this needs a short design first.

## Measured for design 65 (2026-12-25)

🤖 **routing-engineer**: this is a loss of traffic on a settled mesh, not only a missing distinction. On a 24 by 5 grid of still radios 450 m apart, every node holding every route, 34 to 44% of packets between radios 12 to 15 hops apart looped, and every such route read quality 0 (2 seeds). A route at 0 still forwards.

- **Near-perfect links** (quality 252 to 255) help a little: 18 to 20% looped at 12 to 15 hops.
- **A flat penalty of 3 instead of 10:** 0 to 3% looped up to 15 hops, on both link strengths. At 20 to 23 hops (8 pairs) 20 to 60% still looped on the weaker links, against 74 to 100%. On a flat 240-radio mesh, delivery between distant radios rose from 79 to 94%, and from HQ from 64 to 82%.
- Not measured: moving radios, other fields, LoRa (see `wf-l0ra`), and refusing a route at 0. With a penalty of 10 that would also lose the 56 to 66% that arrive at 12 to 15 hops on such routes.

How it differs from `wf-286` (completed): those loops were short, between neighbours on paths of good quality, and came and went. These come from quality running out with distance.

Harness: `design-65/longflat.py` on `claude/project-thread-9jda7c` (`43348b24`), with `WF_HOP` as the penalty.

## Summary of Changes

Built design 66. Of two paths at TQ 0, the one whose OGM has come the fewest hops wins, and a re-flood at TQ 0 never carries more TTL than the chosen path has left. On the long still grid, every distance up to 23 hops now delivers 100% (4 seeds), where 12 to 15 hops delivered 64% and 20 to 23 hops 20%. No change on the wire.

Every node type runs it, because it sits in the selection forwarding already uses:

- `BatmanEngine::rank` and `select_path` (`libs/batman/src/engine.rs`), reached from `CentralRouter` at `libs/wayfinder/src/lib.rs:3724` for its own packets and through `relay_next_hop` for relayed ones.
- `refresh_reflood` at `libs/wayfinder/src/lib.rs:1085`, polled by every shell through `libs/wayfinder-driver-core/src/lib.rs:1106`.

Still open: with far-heard one-way radios, 2 to 4% of packets at 12 hops and more loop, untraced (design 66 section 5). A mesh with older radios keeps part of the problem.
