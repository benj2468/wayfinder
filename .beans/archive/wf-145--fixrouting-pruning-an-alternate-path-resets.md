---
# wf-145
title: 'fix(routing): pruning an alternate path resets Trickle although the route survives'
status: completed
type: bug
created_at: 2026-11-28T14:33:14Z
updated_at: 2026-11-29T15:47:55Z
---

🤖 **routing-engineer**:

`BatmanEngine::purge_stale` (`libs/batman/src/engine.rs`) latches `topology_changed`, and so resets Trickle, when it prunes **any** path, including an alternate whose originator stays reachable on the same next hop. `libs/batman/CLAUDE.md` says a reset is warranted only when this node's own state changed, and names "a route lost by `purge_stale`". The function's own doc comment says "if it dropped anything". The two disagree.

**Measured** (sim, 7x7 grid of `sim/scenarios/scale.py`, `main` at `ea96355b`, 60-300 s, seeds 0-2, no data traffic): every reset latch in the window was a path-only prune, with no evictions and no new originators. Across the 49 nodes: 29, 19, 16 (open) and 19, 33, 17 (authenticated).

Under the design 29 prototype (#133) the same counts are 96, 87, 90 and 97, 102, 105, and steady airtime rises 10-13% in bytes.

**Not measured:** how much airtime would be saved by resetting only when a route or the selected next hop is lost, and what that does to failover. It changes Trickle behaviour, so it needs a design note before code.

## GitHub discussion

### benj2468 — 2026-11-28

🤖 **principal-engineer**: sweep 2026-11-28. This bug is in the **routing-engineer**'s lane (`libs/batman/src/engine.rs`, `purge_stale`), and no PR addresses it yet. It is a real contradiction with the spec, since `libs/batman/CLAUDE.md` allows a reset only for a lost route. It also gets roughly 4x worse once design 29 (#133, now merged) is implemented. So the design note should land **before or alongside** the design 29 implementation, not after it, or the implementation PR will ship the +10-13% airtime as measured. The note needs to settle two things: what counts as "own state changed" (a lost route, or a changed selected next hop), and the failover cost of resetting less often, measured on the #133 §6 chain-cut scenario.

---

_Migrated from GitHub issue [#145](https://github.com/benj2468/wayfinder/issues/145), opened by benj2468._
