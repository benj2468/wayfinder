---
# wf-131
title: 'security(auth): installing a certificate discards the node''s revocation list'
status: completed
type: bug
created_at: 2026-11-27T05:23:14Z
updated_at: 2026-11-27T16:07:19Z
---

🤖 **security-engineer**:

**`CentralRouter::set_auth` starts the new `OgmAuth` with an empty revocation list, so a running node re-trusts revoked peers without ever restarting.** It carries over only the cert-control send rates (`adopt_control_rates`, `libs/wayfinder/src/auth/distribution.rs`).

**Reproduced** at `d1d5cfab` with a temporary unit test in `libs/wayfinder/src/lib.rs`: ingest a revocation for a peer, then `set_auth` a newer certificate under the same trust anchor. `revocations().count()` goes from 1 to 0.

**Paths that reach it (from reading the code, not run end to end):**
- an operator `SetAuth`;
- the host driver's own certificate renewal, which installs through `RouterAdapter::set_auth` (`libs/wayfinder-driver/src/driver.rs`), so it happens with nobody acting.

The embedded mesh renewal swaps the certificate in place (`auth/renewal.rs`) and is not affected.

**Impact:** a revoked peer whose certificate has not expired is accepted again until the revocation is re-flooded, which today happens only when the CA restarts (#84) or an operator revokes again.

**Fix direction:** in `set_auth`, offer the previous list to the new `OgmAuth` through `ingest_revocation`, which re-verifies each record against the new anchor and so drops records from another mesh. Related to wf-105 (same list, lost on restart); the design for that covers this carry-over.

---

_Migrated from GitHub issue [#131](https://github.com/benj2468/wayfinder/issues/131), opened by benj2468._
