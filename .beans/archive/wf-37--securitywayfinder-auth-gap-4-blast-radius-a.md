---
# wf-37
title: 'security(wayfinder-auth): gap-4 blast radius — a misissued cert overwrites a live member cached key (DoS) and can bind a reserved address'
status: completed
type: bug
priority: high
tags:
    - 'area::auth'
    - 'effort::S'
    - 'type::security'
created_at: 2026-09-28T04:41:48Z
updated_at: 2026-09-28T04:41:52Z
---

> Imported from GitLab wf-35, opened 2026-08-28, closed 2026-09-06.

Found by the 2026-08 red-team sweep. Severity: **medium-high**. Root cause is wf-18 (`verify_cert` never binds `node_mac` to `ed_pubkey`); these are two newly-*measured* consequences of it that wf-18 does not spell out, and one has an independent cheap fix.

## Consequence A — identity-substitution DoS (new)
`cache_neighbor` (`libs/wayfinder/src/auth.rs:1846`) keys the neighbour entry by `cert.mac` and **overwrites** it. A second CA-signed cert for a *live* member`s MAC under an attacker key flips the victim`s cached pairwise key on the next accepted OGM. The real member`s genuinely-tagged directed frames then fail `verify_directed` in **both** directions (symmetric ECDH key): measured **0/6 delivery** vs a delivered baseline. A total, sustained DoS of a specific member`s authenticated data plane from one misissued cert — an availability attack the design 09 §4 next-hop-proof fix does not touch.

## Consequence B — reserved-address originator (new, independent fix)
A misissuance can bind a member at a **reserved address**: broadcast, all-zeros, or a multicast (group-bit) MAC. The victim caches a pairwise key against e.g. `ff:ff:ff:ff:ff:ff` and lists it as an admitted member. Contained to admission here (a bare injector cannot answer a next-hop challenge), but a directed frame purporting to originate from "every node"/the null address would pass `verify_directed`.

## Fixes
- A closes with wf-18 (bind MAC to key). Independently, consider whether `cache_neighbor` should refuse to overwrite a *currently-live* member`s key on a second cert.
- B is one cheap check regardless of wf-18`s path: reject a `node_mac` that is broadcast, multicast (group bit set), or all-zeros in `verify_cert` (or `verify_ogm`). Note wf-18 option 1 (derive MAC from key) would subsume B for free.

## Verified by
`attack_misissued_cert_overwrites_live_member` and `attack_reserved_address_originator` in `sim/scenarios/red_team.py` (MR GitLab !150), baselined GAP.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-31.

## This should be split: B is independent of wf-18 and can land now

Confirmed the "root cause is wf-18" framing holds for A but not for B, and A has an
independent cheap mitigation worth having regardless.

### B — reserved-address originator: not blocked on wf-18

`verify_cert` (`libs/wayfinder-auth/src/cert.rs:252`) never inspects the MAC's bits.
`force_locally_administered_unicast` already exists (`libs/wayfinder-auth/src/mac.rs`)
and is applied on the *derive* side; nothing checks it on the *verify* side. Rejecting a
broadcast / group-bit / all-zeros `node_mac` is a few lines, no wire change, no design
dependency. Land it on its own.

### A — identity-substitution DoS: same root cause, but an independent hardening exists

`cache_neighbor` (`libs/wayfinder/src/auth.rs:1984`) finds by `n.cert.mac ==
keys.cert.mac` and unconditionally overwrites. wf-18 removes the precondition, but the
overwrite is independently worth fixing: **refuse to replace a live member's
`ed_pubkey` with a different one, while permitting a same-key renewal.**

The argument for it is that today the receiver is *more permissive than its own CA*.
The issuing side already enforces exactly this policy
(`libs/wayfinder-server/src/authority.rs:1880-1905`):

- same ed key, new window (renewal) → re-issued immediately, never re-parked;
- different ed key while the old cert is inside its validity window → rejected;
- **revocation does not lift the lock**, deliberately. Per the comment at
  `authority.rs:1888-1899`, matching on revocation *status* made a revoked record
  invisible to the lock, so revoking a node handed its MAC to whoever asked next under
  a key of their choosing — and since revocation is judged by date, the resulting cert
  post-dated the record and was honoured mesh-wide. "Revocation defeated by the act of
  revoking."

So the legitimate re-key flow is **not** revoke-then-re-enroll. It is
`authority.rs:1861`: "the escape hatch for a genuine re-key: wait out the TTL, then
re-submit", asserted by `an_issued_mac_stays_protected_after_its_held_entry_is_evicted`
(`authority.rs:3520-3537`). Revocation cancels a *credential*; the TTL gates the
*address*. Two independent things.

Mirroring that at the receiver needs **no new flow**, because three mechanisms already
compose:

- ingesting a revocation calls `evict_neighbor` (`libs/wayfinder/src/auth.rs:791`), so
  the cached key is gone and the new rule has nothing to collide with;
- a lapsed cert is dropped by `evict_expired_neighbors` and treated as absent by
  `live_neighbor` (`auth.rs:1834`), so once the TTL is out the new key caches normally;
- re-admission is already modelled by `RevocationRecord::cancels` comparing the record's
  instant against the cert's `not_before`.

Two edges to decide explicitly rather than inherit:

- **`now_unix == 0`.** `live_neighbor` treats everything as live when unclocked, so a
  naive mirror would make an unclocked node refuse a legitimate re-key forever. Gate the
  refusal on `now_unix != 0`: such a node cannot judge cert validity at all, and the CA
  itself fails closed on a zero clock (`authority.rs:1850`).
- **x_pubkey-only rotation.** The CA's lock compares only `c.ed_pubkey == ed`, so an
  x-only rotation is permitted at issuance. Key the receiver rule on `ed_pubkey` too, or
  it would reject something the CA will happily sign.

### Bonus: this rule is also the collision detector

`derive_mac` yields 46 bits of address space, not 48 (see my note on wf-18). Accidental
collisions are negligible (7.1e-9 at 1,000 nodes), but a *ground* collision is days of
GPU time, and either way two distinct `ed_pubkey`s claiming one MAC currently go
undetected — `cache_neighbor` just overwrites, and it would present as unexplained route
flapping. Pairing this rule with a `wayfinder-alarm` raise makes that case diagnosable
instead of a mystery. Worth doing as part of the same change.

### Suggested split

- **Now, independently:** B's reserved-address check.
- **Now, independently:** A's `cache_neighbor` rule + alarm. Closes the measured DoS
  without waiting on a wire-level decision, and remains defense-in-depth afterwards —
  at 46 bits the layering still matters.
- **With wf-18:** A's root cause.

---

_Migrated from GitHub issue [#37](https://github.com/benj2468/wayfinder/issues/37), opened by benj2468._
