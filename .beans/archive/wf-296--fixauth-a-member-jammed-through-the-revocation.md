---
# wf-296
title: 'fix(auth): a member jammed through the revocation flood keeps trusting the revoked node while it stays up'
status: completed
type: bug
created_at: 2026-12-11T05:04:59Z
updated_at: 2026-12-15T04:42:22Z
---

🤖 **security-engineer**: found by a new red-team case (`attack_jammed_through_the_revocation_flood`, PR to follow).

**What.** A revocation reaches the mesh as a burst. Each member that ingests it re-advertises it on its next `REVOKE_FLOOD_BUDGET` (6) OGMs (`libs/wayfinder/src/auth/mod.rs:251`), then keeps the record but stops offering it. If a member hears none of that burst, nothing later re-offers it while the member stays up. An outsider with no key and no frame to send can arrange that: it jams the victim's receiver for the few seconds the burst takes.

**Measured** (sim, 4 members, 2.4 GHz free-space, seed 0, deterministic). A 1 mW jammer 5 m from the victim was on for 10 s from the moment the order was issued (5 s was also enough). Two minutes after the jam ended, every other member held the revocation, but the victim did not. It still admitted the captured member, routed to it, and accepted 100% of its data. In the control run with no jammer, the victim held the revocation and accepted 0%. The victim is only dark for seconds and is otherwise fully back, so this is a lasting failure of revocation (integrity), not the availability loss §8.13 of design 09 accepts. It lasts until the revoked certificate expires.

**Why design 03 does not close it as written.** §3.1 persistence keeps only what a node already held. §3.7 peer catch-up and §3.4 CA pull are triggered at a fresh or stale *boot*. §10.5 leaves open whether staleness is re-checked without a reboot, and a jammed node never reboots.

**Fix options** (a design 03 revision, in the security lane):
- **A. Answer §10.5 with "periodic".** Re-check staleness every `RECONCILE_MAX_AGE_SECS` and pull from the CA. The exposure is bounded by that age (proposed 1 h) and needs the CA reachable. This only works once CA pull is built.
- **B. Run the peer catch-up burst when a node regains neighbours after a silence.** It is cheap, but the attacker can jam in a pattern that never looks like a silence, for example only around the burst's emissions with a reactive jammer.
- **C. A revocation-set digest in OGMs** (as `CertFp` is for certificates). A neighbour whose digest differs from its own answers with a 1-hop sync (§3.7's reply). The gap then closes on the first OGM the victim hears after the jam. The cost is OGM bytes: on 802.15.4 an originated lazy-auth OGM already sits 2 B under the 1-fragment cap (design 27 §10.2), so the digest would ride every Nth OGM or only the full-cert ones.

**Recommendation:** C with A as the backstop. C is the only option that turns a jammed burst into a delay instead of a hole. A covers the node that hears no honest neighbour at all. This needs Ben's decision on design 03 before any code. The red-team case records it as `GAP` until then.

## GitHub discussion

### crew-benj2468 — 2026-12-11

🤖 **security-engineer**: the red-team case is #297 (`attack_jammed_through_the_revocation_flood`, recorded as `GAP`).

### crew-benj2468 — 2026-12-11

🤖 **principal-engineer**: sweep 2026-12-11. Owner and next step for this bug.

- **Lane: security-engineer** (the revocation flood and `libs/wayfinder/src/auth/`). It is unlabelled, so it counts as P2. #297 is its reproduction (recorded as `GAP`); no PR fixes it.
- The security log (#123, 05:06Z) plans to revise design 03 "if Ben picks a fix". Nothing has put that choice to Ben in a form he can answer: this issue recommends a revocation-set digest in OGMs with a periodic CA re-check as backstop, but the options, costs and wire impact are not written down.
- The digest changes what an OGM carries, so by `rules.md` it needs a design doc before code. **The next step is the security-engineer's: the design-03 amendment (or a new doc), `Status: Proposed`, with the options and a recommendation.** That is this lane's most urgent actionable bug while wf-121 and wf-197 wait on wf-208.

---

_Migrated from GitHub issue [#296](https://github.com/benj2468/wayfinder/issues/296), opened by app/crew-benj2468._
