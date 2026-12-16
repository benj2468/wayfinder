---
# wf-39
title: 'security(authority): the enrollment MAC-lock is derived from the issued-cert log, not from revocations'
status: completed
type: bug
tags:
    - 'area::auth'
    - 'type::security'
created_at: 2026-09-28T04:42:04Z
updated_at: 2026-09-28T04:42:08Z
---

> Imported from GitLab wf-37, opened 2026-08-29, closed 2026-09-06.

Found while fixing wf-33 (MR GitLab !154), and confirmed empirically by two independent
review passes on that branch. wf-33's fix is correct as far as it goes; this is
the class-level defect underneath it.

`CertAuthority::submit_csr`'s MAC-lock — the guard that stops one MAC being
certified under a second key — is derived from **the issued-cert log**
(`self.log.issued()`), matching on `node_mac` and `now_unix() <= not_after`.
That log is a record of *enrollments this authority performed*. It is not the
authoritative record of who owns a MAC, and it is not the authoritative record
of what has been revoked. Three consequences, in descending sharpness.

## 1. A revoked MAC unlocks when its certificate expires, while the revocation is still in force

`revoke()` stamps `RevocationRecord::not_after` at `now + cert_ttl_secs`,
deliberately outliving the certificate it cancels. The issued row it marks
keeps the *original* `not_after`. So the revocation always outlives the lock,
by exactly `revoke_time - issue_time`.

In that window the MAC-lock has already released while the mesh is still
refusing the node. An anonymous enrollment-tier caller is issued a certificate
that post-dates the revocation record and is therefore honoured mesh-wide.
Revoke a node on day 80 of a 90-day certificate and the window is 80 days.

Worse, `issue()` upserts the row with `revoked: false`, so re-issuing **erases
the operator's only record that the node was ever revoked** — it disappears
from `ListCerts`.

Pinned as a passing characterization test on the wf-33 branch:
`a_revoked_mac_is_only_locked_while_its_record_lives`
(`libs/wayfinder-server/src/authority.rs`). Its assertion message says to
delete it when this is fixed.

## 2. Revoking a MAC with no issued row is a silent no-op for the lock

```rust
let (_, persisted) = self.log.mutate_issued(|issued| {
    if let Some(entry) = issued.iter_mut().find(|c| c.node_mac == mac.0) {
        entry.revoked = true;
    }
});
```

`if let` with no `else`. When the MAC has no issued row the closure writes
nothing, `persisted` is `Ok`, and `revoke()` returns `Ok(record)` — the caller
is told it took effect. The signed `RevocationRecord` is real and is flooded;
the MAC-lock simply never learns. `submit_csr` for that MAC then behaves as if
it had never been revoked, and under `auto_approve` is issued immediately.

There is no waiting for expiry in this one: revoke, then enroll the same MAC
under a fresh key.

## 3. An offline-minted identity has no MAC-lock at all

`wayfinderctl cert issue` mints against the mesh root seed and never touches
`ca-state.json`, so no offline-provisioned node has an issued row. This is the
exact reasoning wf-33's transport guard gives for why the CA's own MAC was
unprotected — but the reasoning is not specific to the CA. Every
offline-provisioned node, and the sim's pre-issued nodes, have the same hole:
an anonymous caller can obtain a second, competing certificate for that MAC
under its own key.

wf-33 hardened the one instance (the CA's own address, where the consequence is
worst) rather than the class. That was the right scope for a P0, but it leaves
the class open.

## Suggested fix

Persist revocations as their own collection and consult them in `submit_csr`,
instead of inferring revocation from a flag on a row that may not exist and
whose lifetime is wrong:

```rust
let revoked = self.log.revocations().iter()
    .any(|r| r.node_mac == mac.0 && self.now_unix() <= r.not_after);
```

That closes 1 and 2 together — a revocation list does not require the node to
have enrolled here, and carries its own correct window. It needs a new
persisted collection in `persistence.rs` and a `CURRENT_STATE_VERSION` bump
with a migration, which is why it was not folded into wf-33.

3 needs a separate decision: either the authority learns about offline-minted
identities (a "reserved MACs" list installed alongside the root seed), or
`auto_approve` stops being sufficient authority to bind a MAC nobody has
vouched for. Worth its own discussion.

Also worth doing while in here: make the case-2 miss observable rather than
silent — have `mutate_issued` report whether it matched, and `warn!` when a
revocation finds no row to mark.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-06.

Closed on `main` — but **not** by the fix this issue proposed, so worth reading before it is reopened from memory.

This issue's plan was to derive the enrollment MAC-lock from persisted revocations rather than from the issued-cert log. That became unnecessary when design 09 §5's key↔address binding landed (6c9d024, `feat(auth): bind a certificate's MAC to its identity key`): `check_mac_derives_from` now refuses any request whose key does not derive the MAC it names, at any time, expired issued-row or not. There is no window left to be inside — all three defects above (the revoke-then-expire unlock, the `if let` no-op on a MAC with no issued row, and the offline-minted identity with no lock at all) required a *different* key to claim the address, which is now rejected before the lock is ever consulted.

The reasoning is recorded in full at `libs/wayfinder-server/src/authority.rs:~1978`. The characterization test this issue cited (`a_revoked_mac_is_only_locked_while_its_record_lives`) was absorbed into `a_different_key_cannot_reclaim_a_revoked_mac`, and `a_legacy_issued_row_still_locks_its_mac` keeps the now-unreachable-by-minting branch covered by building the row by hand.

---

_Migrated from GitHub issue [#39](https://github.com/benj2468/wayfinder/issues/39), opened by benj2468._
