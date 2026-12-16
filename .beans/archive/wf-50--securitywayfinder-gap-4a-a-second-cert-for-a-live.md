---
# wf-50
title: 'security(wayfinder): gap-4A — a second cert for a live member''s MAC overwrites its cached pairwise key (DoS)'
status: completed
type: bug
priority: high
tags:
    - 'area::auth'
    - 'effort::S'
    - 'type::security'
created_at: 2026-09-28T04:42:51Z
updated_at: 2026-09-28T04:42:53Z
---

> Imported from GitLab wf-48, opened 2026-08-31, closed 2026-08-31.

Child of wf-37 (consequence A). Split out per the analysis note on wf-37: A shares its root
cause with wf-18 but has an **independent, cheap hardening** worth landing on its own.

## What

`cache_neighbor` (`libs/wayfinder/src/auth.rs`) finds a neighbour by `n.cert.mac ==
keys.cert.mac` and **unconditionally overwrites** it. A second CA-signed cert for a live
member's MAC under an attacker key flips the victim's cached pairwise key on the next
accepted OGM, and the real member's genuinely-tagged directed frames then fail
`verify_directed` in **both** directions (the ECDH key is symmetric). Measured **0/6
delivery** against a delivered baseline: a total, sustained DoS of one member's
authenticated data plane from a single misissued cert.

## Fix

Refuse to replace a **live** member's `ed_pubkey` with a *different* one; permit a
same-key renewal. This makes the receiver no more permissive than its own CA, which
already enforces exactly this policy at issuance
(`libs/wayfinder-server/src/authority.rs`): same ed key + new window → re-issued; a
different ed key while the old cert is inside its validity window → rejected; and
revocation deliberately does **not** lift the lock.

No new flow is needed — three existing mechanisms compose:

- ingesting a revocation calls `evict_neighbor`, so the cached key is gone and the new
  rule has nothing to collide with;
- a lapsed cert is dropped by `evict_expired_neighbors` and treated as absent by
  `live_neighbor`, so once the TTL is out the new key caches normally;
- re-admission is already modelled by `RevocationRecord::cancels`.

Two edges to decide explicitly rather than inherit:

- **`now_unix == 0`.** `live_neighbor` treats everything as live when unclocked, so a
  naive mirror would make an unclocked node refuse a legitimate re-key forever. Gate the
  refusal on `now_unix != 0` — such a node cannot judge cert validity at all, and the CA
  itself fails closed on a zero clock.
- **x_pubkey-only rotation.** The CA's lock compares only `ed_pubkey`, so an x-only
  rotation is permitted at issuance. Key the receiver rule on `ed_pubkey` too, or it
  would reject something the CA will happily sign.

## Also: raise an alarm

`derive_mac` yields 46 bits of address space. Accidental collisions are negligible
(7.1e-9 at 1,000 nodes) and a ground collision is days of GPU time, but today two
distinct `ed_pubkey`s claiming one MAC go entirely undetected — `cache_neighbor` just
overwrites, and it would present as unexplained route flapping. Pair the refusal with a
`wayfinder-alarm` raise so the case is diagnosable instead of a mystery.

## Relationship to wf-18

This is defense in depth, not a replacement. wf-18 (`verify_cert` binding `node_mac` to
`ed_pubkey`) removes the precondition; at 46 bits the layering still matters afterwards.

## Verified by

`attack_misissued_cert_overwrites_live_member` in `sim/scenarios/red_team.py` (MR GitLab !150),
currently baselined GAP.

---

_Migrated from GitHub issue [#50](https://github.com/benj2468/wayfinder/issues/50), opened by benj2468._
