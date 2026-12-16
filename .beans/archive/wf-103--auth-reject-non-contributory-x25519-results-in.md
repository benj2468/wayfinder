---
# wf-103
title: 'auth: reject non-contributory x25519 results in pairwise_key and at the ca'
status: completed
type: bug
priority: high
tags:
    - 'area::auth'
    - 'effort::S'
    - 'type::security'
created_at: 2026-10-18T22:55:00Z
updated_at: 2026-10-18T23:46:36Z
---

## Problem

`Keypair::pairwise_key` (`libs/wayfinder-auth/src/key.rs:121`) runs X25519 against the peer's certified `x_pubkey` without checking that the result is contributory. A low-order public key makes the shared secret all-zero, and therefore known to everyone. The returned pairwise key is then `BLAKE2s("wayfinder-pairwise-v1" ‖ 0³²)`, which anyone can compute.

Nothing upstream rejects such a key:

- the CA's enrollment paths check only that `x_pubkey` is 32 bytes (`libs/wayfinder-server/src/authority.rs:861`, `:2098`);
- `Authority::issue_cert` stores it as given (`libs/wayfinder-auth/src/authority.rs:62`);
- `verify_cert` never inspects it (`libs/wayfinder-auth/src/cert.rs:382`).

## Impact

An enrolled member whose cert carries a low-order `x_pubkey` makes every pairwise key it shares computable by an outsider. This can happen deliberately or through a key-generation bug. Directed-frame tags (`frame_tag`) between that member and any peer can then be forged by anyone in range, in both directions. Outsiders cannot exploit this on their own: they still need a cert from the CA.

Design 27 (#102) previously treated this as safe "as long as the CA validates `x_pubkey`". The CA does not, and Phase 2's exchanged link keys would be derived from this same secret.

## Fix

- In `pairwise_key`, check `SharedSecret::was_contributory()` and return an error rather than a key. In `ogm.rs:329`, treat that error as a failed cert verification for that neighbor.
- In the CA, reject a non-contributory `x_pubkey` at enrollment and in `issue_cert`, so such a cert is never minted. One way to check: run a DH against a fixed scalar and call `was_contributory()`.
- Tests, red first:
  - `pairwise_key` with each low-order point (the all-zero key at least) is an error;
  - the CA refuses to issue for one;
  - a verified cert carrying one yields no pairwise key, so no directed tag is accepted.

---

_Migrated from GitHub issue [#103](https://github.com/benj2468/wayfinder/issues/103), opened by benj2468._
