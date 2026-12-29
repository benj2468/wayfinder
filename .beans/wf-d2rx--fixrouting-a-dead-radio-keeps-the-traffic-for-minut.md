---
# wf-d2rx
title: 'fix(routing): notice a dead radio sooner when a neighbour is still heard on another'
status: completed
type: bug
priority: high
tags:
    - area::routing
created_at: 2026-12-22T05:00:00Z
updated_at: 2026-12-24T16:13:39Z
---

🤖 **routing-engineer**: measured on a bug hunt for Ben. Builds on PR 457 (wf-k7rq).

**What happens.** Two nodes share two radios and one radio goes silent. Traffic keeps going out on the dead one until the router stops trusting it, although the neighbour is still heard on the other.

**Measured** in a scratch simulation that is not in the tree: two nodes, two radios, a frame every 500 ms, five runs each, longest time with nothing delivered.

| Settings | `main` | with PR 457 |
|---|---|---|
| defaults (`i_max` 32 s) | 352 to 392 s | 80 to 96 s |
| `i_max` 32 s, keep-alives every 5 s | 352 to 392 s | 92 to 96 s |
| `i_max` 8 s, keep-alives every 1 s | 84 to 95 s | 23 to 24 s |

When the links report no signal metrics and the dead radio is interface 0, nothing is lost.

**Why keep-alives do not help.** They are tracked per neighbour, not per neighbour and interface (`libs/batman`). A neighbour still heard on the good radio counts as alive, and nothing records that its keep-alives stopped arriving on the other. PR 457 waits three `i_max` before it calls an interface quiet, whatever the keep-alive rate.

**A likely fix.** Once PR 457 has merged, let keep-alives count per interface: where a neighbour sends them on a link, a few missed ones mark that link quiet. A 5 s keep-alive could then move traffic within about 15 s. Merging PR 457 already takes most of the outage away.

## Design (2026-12-23)

Design 62 Part C (`docs/design/62-fading-silent-routes-and-links.md`), once merged, is the spec for this.

## Summary of Changes

Design 62 Part C. Each link-quality row now learns the gap between the neighbour's keep-alives on that link, and the link counts as quiet after six of the longest recent gap, or after three `i_max` as before, whichever is sooner. In the two-radio test (`i_max` 32 s, keep-alives every 5 s) traffic leaves the dead link after 25 s instead of 94 s, and it never leaves a working link in ten minutes.

This helps only where keep-alives are turned on, which they are not by default, and on an open mesh. An authenticated mesh sends where the neighbour last proved itself, which wf-9o5t covers. Not tried on real radios.
