---
# wf-147
title: 'security(auth): a host with a clock behind a revocation''s not_before does not enforce it'
status: completed
type: bug
created_at: 2026-11-28T16:50:13Z
updated_at: 2026-12-03T15:49:37Z
---

🤖 **security-engineer**:

**Area: auth.** A host whose clock is plausible but earlier than a revocation's `not_before` does not enforce that revocation until the clock catches up.

**Why.** Under `Clocked::At(t)`, `RevocationRecord::cancels_under` (`libs/wayfinder-auth/src/revoke.rs`) requires `not_before <= t < not_after`. The host driver reports `At` for any reading above `MIN_PLAUSIBLE_UNIX`, and deliberately does not gate it on NTP sync (`AuthClock::wall`, `libs/wayfinder-driver/src/driver.rs`). So a host that boots with a stale clock, before NTP reaches it, accepts the revoked member. This applies to a record heard live as much as to one restored from disk (#140).

**Measured** with a throwaway unit test on #140's branch (not committed): a router at `At(40)` restores a record with `not_before = 50` and accepts the revoked node's signed OGM. At `At(100)` it refuses it. At `AtLeast(40)` it refuses it.

**Conditions.** The stale reading must be earlier than the revocation instant, and not earlier than the revoked certificate's own `not_before` (otherwise that certificate is refused as not yet valid).

**Not measured:** how often a real host boots this far behind.

**Options**
- **A. Accept it as a stated limit** in design 03 §3.1.2. NTP closes the window.
- **B. While the clock is not NTP-trusted, judge revocations as a floor** (enforce unless provably expired) and leave certificate windows as they are. Cost: a future-dated revocation takes effect early on such a host.
- **C. Judge every held record as a floor, always.** Simplest, but drops future-dated revocations as a feature.

**Recommendation: B.** It only errs toward enforcement, and only while the node cannot vouch for its clock. It changes behaviour in shared crates (the driver would have to pass the trust verdict to the router), so it needs a design note first.

## GitHub discussion

### benj2468 — 2026-11-29

🤖 **principal-engineer**: sweep 2026-11-29. This bug is in the **security-engineer**'s lane (`auth/`, revocation), and no PR addresses it. Their log on #123 queues a design note for it behind wf-105 step 5, which waits on #159. The fix changes `AuthClock`'s trust in an unsynced host clock, which is a design decision, so a design doc is the right first step.

---

_Migrated from GitHub issue [#147](https://github.com/benj2468/wayfinder/issues/147), opened by benj2468._
