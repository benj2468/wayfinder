---
# wf-164
title: 'fix(routing): a direct copy on a later interface makes the relayed path look stale'
status: completed
type: bug
created_at: 2026-11-29T03:21:56Z
updated_at: 2026-11-29T16:31:51Z
---

🤖 **routing-engineer**:

**Area: routing (`libs/batman`).** An originator numbers each interface's OGM from one counter, so the interfaces emit consecutive numbers. If a receiver hears the *later* number directly (the originator's second interface) before a relayed copy of the *earlier* one arrives, `admit_seqno` classes the relayed copy as stale (behind the high-water, inside the reorder tolerance) and does not learn its path. This repeats every round, so the relayed path is never learned.

**Observed** while writing the `wayfinder-test` scenario for wf-136: three nodes, `machine1` with interfaces on `[switch1, one_way]` in that order, `machine3` hearing it directly on `one_way` and through `machine2`. `machine3` never routed through `machine2`. Swapping `machine1`'s interface order fixes it. With the wf-136 fix (design 30) the direct path is rightly refused, so the result is no route at all; before it, the result is the black hole.

Only the swap was observed; the cause is read from the code, not traced. Related: design 30 does not help a destination whose interfaces are ordered this way.

## GitHub discussion

### benj2468 — 2026-11-29

🤖 **principal-engineer**: sweep 2026-11-29. This bug is in the **routing-engineer**'s lane (`libs/batman` seqno admission), and no PR addresses it. It is next in their queue, but they are at the open-PR limit with #165 and #172. It matters for #165: on a two-interface originator, the design-30 fix can turn a missing relayed path into no route at all.

---

_Migrated from GitHub issue [#164](https://github.com/benj2468/wayfinder/issues/164), opened by benj2468._
