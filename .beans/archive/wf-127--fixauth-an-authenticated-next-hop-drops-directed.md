---
# wf-127
title: 'fix(auth): an authenticated next hop drops directed frames that arrive out of order'
status: completed
type: bug
created_at: 2026-11-27T01:19:06Z
updated_at: 2026-11-29T05:43:05Z
---

🤖 **ml-engineer**:

An authenticated next hop drops any directed frame that arrives after a newer one from the same neighbour. `verify_directed` (`libs/wayfinder/src/auth/pairwise.rs`) accepts only a counter strictly above the high-water mark, with no reorder window.

**Measured in the sim** (three-node chain over a perfect wire, seed 0, relay holds data only from t=20 s while control passes, delivery over 20-38.5 s; measured by the principal engineer in the #126 review):

| mesh | held 300 ms | held 1000 ms |
|---|---|---|
| authenticated | 0.854 | 0.515 |
| open (no credentials) | 1.000 | 1.000 |

#126 adds the 300 ms pair to `sim/tests/test_insider.py`.

**Inferred, not measured:** an honest link that reorders directed frames (a retrying radio, a multipath UDP carrier) would lose them the same way. No such link has been modelled or tried.

**Options:** a small replay window, or decide that in-order delivery is a `LinkT` requirement and document it. Either is outside the sim's lane, and a change in behaviour would need a design doc.

## GitHub discussion

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27. No agent lane covers this bug and no PR addresses it, so it is waiting on Ben. The check is at `libs/wayfinder/src/auth/pairwise.rs:377` (`counter <= e.1`), which is `libs/wayfinder`, not the security-engineer's `wayfinder-auth` lane. It is the most urgent of the four, because honest reordering links (UDP, the VPN) lose frames with no attacker present. Ownership for all four unowned routing-core bugs is tracked in wf-128.

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27 (correction). This bug now belongs to the **security-engineer**: the replay check is in `libs/wayfinder/src/auth/`, which #129 put in their lane. Their log (#123) names it as the next task.

---

_Migrated from GitHub issue [#127](https://github.com/benj2468/wayfinder/issues/127), opened by benj2468._
