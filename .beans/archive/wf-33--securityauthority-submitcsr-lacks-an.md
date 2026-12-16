---
# wf-33
title: 'security(authority): SubmitCsr lacks an own_mac/revoked guard — revocation reversal and CA-MAC claim'
status: completed
type: bug
priority: critical
tags:
    - 'area::auth'
    - 'effort::M'
    - 'type::security'
created_at: 2026-09-28T04:41:25Z
updated_at: 2026-09-28T04:41:27Z
---

> Imported from GitLab wf-31, opened 2026-08-28, closed 2026-08-29.

Found by the 2026-08 red-team sweep (management-API review), reproduced with passing Rust tests. Severity: **high** when `auto_approve` is on (defaults false; shipped CA false, docker sim true). With approval required both degrade to an operator-visible pending CSR — but the queue shows a raw MAC with nothing marking it as the node`s own address.

The tier table itself is sound (all 41 `rpc_table!` entries reviewed; tier derived only from the TLS-authenticated key). The problem is what the enrollment tier`s one mutation (`SubmitCsr`) is allowed to *name*.

## Case A — revoking a MAC frees it for anonymous re-claim under a different key
`libs/wayfinder-server/src/authority.rs:~1888` — the different-key reject guard`s `find` predicate includes `!c.revoked`, so a revoked MAC returns `None` and falls through to `issue()`, which clears the revoked flag in place. An Enrollment-tier caller obtains a root-signed cert for the just-revoked MAC under **their own** key; since revocation is by invalidity date (4f538ad), the new cert post-dates the record and is honoured mesh-wide. **Revocation is defeated by the act of revoking.**

## Case B — a MAC the CA never CSR-issued (e.g. its own offline-minted identity) is guarded by nothing
The guard consults only `self.log.issued()`. The production CA`s membership cert is minted offline (`wayfinderctl cert`) and never enters that log. `submit_csr` does no key<->MAC binding (`:1877`). Under `auto_approve`, an anonymous caller mints a cert binding the CA`s MAC to attacker keys -> member tier + OGM-signing as the CA + registers as the CA`s device via `GetVpnEnrollment`.

## Suggested fix
This is the sibling of commit a20322a`s `RevokeNode` `own_mac` guard, which `SubmitCsr` never got. Add `own_mac` to `RouterFacts` and refuse a `SubmitCsr` naming it (or refuse it in `transport.rs` beside the `RevokeNode` guard). Separately, drop `!c.revoked` from the different-key guard predicate so a revoked MAC stays MAC-locked while same-key re-admission still works.

## Repro
Standalone Rust tests were written (in the session scratchpad, not committed): `revocation_frees_the_mac_for_an_anonymous_different_key_reclaim`, `an_offline_minted_mac_such_as_the_cas_own_is_claimable_anonymously`. Natural in-tree home: `libs/wayfinder-server/src/authority.rs` `mod tests`, beside `a_different_key_cannot_reclaim_an_already_issued_mac`.

---

_Migrated from GitHub issue [#33](https://github.com/benj2468/wayfinder/issues/33), opened by benj2468._
