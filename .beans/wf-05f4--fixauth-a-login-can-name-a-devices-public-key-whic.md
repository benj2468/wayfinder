---
# wf-05f4
title: 'fix(auth): a login can name a device''s public key, which overwrites that device''s record and clears its revocation'
status: completed
type: bug
priority: critical
tags:
    - area::auth
    - type::security
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit and **reproduced** at 166b7d30 with unit tests in `authority.rs` for all three cases except the CA's own key, which was only read.

**Where.** `libs/wayfinder-server/src/authority.rs`: `authenticate_user` (2163-2187), `live_holder` (790), `submit_csr`, `renew_holder`.

`authenticate_user` takes `ed_pubkey` from the request, with no proof that the caller holds the key and no check against the issued log. It derives the MAC from that key and replaces any row for the MAC with a session row (`revoked: false`, `user: true`). `live_holder` does not look at `user`, so the session then counts as an enrolled device in good standing. The comment there says the MAC "can never contend with a device's"; that is false.

**What follows**, from any account, a viewer's included:
- **Un-revoke.** Log in with a revoked device's key, then `SubmitCsr` with it: a device certificate comes back without approval, dated after the revocation, so `names_cert` misses it.
- **Skip approval.** The same with a new key, under `auto_approve: false`.
- **Revoke a victim.** Log in naming another device's key, then have the account's sessions revoked: the CA signs a revocation that cancels the device's real certificate. The CA's own key can be named too, since `names_own_mac` in `transport.rs` covers only `SubmitCsr` and `ApproveCsr`.

An enrollment token, when one is set, still gates `SubmitCsr`. It does not gate the login or the revocation case.

**Smallest fix**, all three parts:
1. In `authenticate_user`, refuse before minting when the log holds any row for that MAC with `user == false`.
2. Make `live_holder` ignore `user` rows.
3. Refuse the CA's own MAC for `AuthenticateUser` in the transport: its certificate is not in the log, so part 1 misses it.

Part 1 depends on the device's row still existing. A proof of possession by the session key is the full fix, and a wire change.

## Summary of Changes

A login that names a key already on file for a device, or for another account, is refused before a certificate is minted, and the record is left alone. A live session's key can no longer be enrolled, approved or renewed as a device: that would replace the row that ties the session to its account, so disabling the account would miss it. A revoked session's key is parked even under `auto_approve`. The transport refuses a login naming the authority's own key.

Not done: proof that the caller holds the session key, which is a wire change. Until then a login can still name a key that is not in this authority's log, such as that of a device certified offline with `wayfinderctl cert`. Filed as wf-68te.
