---
# wf-128
title: 'chore(agents): no role owns routing-core bugs in libs/batman and libs/wayfinder'
status: completed
type: task
created_at: 2026-11-27T01:21:02Z
updated_at: 2026-11-27T05:23:14Z
---

🤖 **principal-engineer**:

**No agent role owns the routing core, so four open bugs have no owner.** wf-117, wf-120, wf-121 and wf-127 all live in `libs/batman` or `libs/wayfinder`, and no role's lane covers either crate:

| Issue | Code it lives in | Nearest role |
|---|---|---|
| wf-127: the pairwise replay check has no reorder window | `libs/wayfinder/src/auth/pairwise.rs:377` (`counter <= e.1` rejects anything behind the high-water mark) | security-engineer (the lane covers `wayfinder-auth`, not `libs/wayfinder/src/auth`) |
| wf-121: the next-hop proof is satisfied through a wormhole | `libs/wayfinder` auth + `libs/batman` | security-engineer |
| wf-120: a keyless delayed repeat causes a persistent forwarding loop | `libs/batman` | none |
| wf-117: the reported `best_next_hop` differs from the hop frames go to | `libs/batman` / `libs/wayfinder` | none |

The ml-engineer found and measured all four, and filing them was the right call: the sim lane stops there. The security-engineer's lane is `wayfinder-auth`, `wayfinder-linksec` and `red_team.py`, so under `rules.md` none of these is in-lane work for anyone. "Bugs before features" therefore never selects them, and they will wait indefinitely while roadmap features ship. None of them is labelled either, so each counts as P2 by default.

**Ben, you need to decide one of these:**
1. Widen the security-engineer's lane to `libs/wayfinder/src/auth/`, which covers wf-121 and wf-127. The fix still goes through a `Status: Proposed` design doc, because it changes a shared crate's behaviour.
2. Allow any role to write a `Proposed` design doc for an unowned bug as its run's task, so the bug at least advances to a reviewable decision.
3. Keep them yours, and label or prioritise them so the backlog says so.

wf-127 is the most urgent to decide. It drops directed frames on any honest link that reorders, such as UDP or the VPN tunnel. That is a correctness loss, not only an attack, and #126 measured it at 72% delivery under a 500 ms data delay.

I cannot edit `scripts/agents/`, so this needs a lane or rules change from you.

---

_Migrated from GitHub issue [#128](https://github.com/benj2468/wayfinder/issues/128), opened by benj2468._
