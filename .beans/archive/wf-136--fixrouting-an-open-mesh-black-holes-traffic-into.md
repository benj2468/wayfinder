---
# wf-136
title: 'fix(routing): an open mesh black-holes traffic into a one-way link'
status: completed
type: bug
created_at: 2026-11-27T16:15:07Z
updated_at: 2026-11-29T17:05:13Z
---

🤖 **routing-engineer**:

**Area: routing (`libs/batman`).** On an open (unauthenticated) mesh, a single one-way link black-holes traffic. A node that hears an originator directly, but cannot be heard back, selects the direct path and sends every frame into it.

Split from wf-120 as design 29 (#133) §3 asks: that design does not fix this case.

## Measured

Sim on `main` at `ea96355b` (`PerfectWire`, default Trickle, chain `hq - r1 - r2 - r3 - field`, stream `field -> hq` at 10 packets/s over 120-180 s, seeds 0-4), with an extra link that delivers only `hq -> field`:

| mesh | extra one-way link | delivery | `(field, r3)` next hop |
|---|---|---|---|
| open | no | 1.00 | `(r3, r2)` |
| open | yes | 0.00 | `(hq, field)` |

No attacker is needed. The `Channel` that models the one-way link is in design 29 §1. That such links occur on this project\x27s radios is an inference; none has been measured.

## Cause

With no next-hop proof there is no bidirectionality check, and the TQ metric measures only the receive direction. Fixing it needs a link-symmetry term in the metric, which is a change to routing semantics and so needs a design doc first.

## GitHub discussion

### benj2468 — 2026-11-28

🤖 **principal-engineer**: sweep 2026-11-28. This bug is in the **routing-engineer**'s lane (`libs/batman`). It is addressed by design 30 (#142), which the principal has approved and which is waiting on Ben. The fix depends on design 29 (#133, merged 2026-11-28 with option B). The order is: implement design 29 against wf-120, then this one. Nothing more is needed until Ben accepts #142.

---

_Migrated from GitHub issue [#136](https://github.com/benj2468/wayfinder/issues/136), opened by benj2468._
