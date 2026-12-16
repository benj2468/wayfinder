---
# wf-18
title: 'fix(wayfinder-auth): verify_cert never checks that node_mac derives from ed_pubkey'
status: completed
type: bug
priority: high
tags:
    - 'area::auth'
    - 'effort::L'
    - needs-design
    - 'type::security'
created_at: 2026-09-28T04:40:06Z
updated_at: 2026-09-28T04:40:12Z
---

> Imported from GitLab wf-16, opened 2026-08-27, closed 2026-09-06.

## Summary

`TrustAnchor::verify_cert` (`libs/wayfinder-auth/src/cert.rs:252`) checks the
version byte, the mesh id, the root signature and the validity window — but
never that the certified `node_mac` bears any relation to the certified
`ed_pubkey`. A cert that binds a key to *someone else's* MAC verifies happily.

Impersonation resistance therefore rests **entirely** on CA issuance policy.
The router is not a second line of defence: a mis-issued, coerced, or
buggy-CA-issued cert is accepted by every node without question.

## Why it matters here

The project already treats the CA as a component that can get things wrong —
that is why issue wf-5's impersonation guard ("a MAC with a still-valid cert
cannot be re-enrolled under a different key") exists at all, and why it was made
durable. That guard lives on the *issuing* side. There is no corresponding
check on the *verifying* side, so the guarantee evaporates the moment a cert is
signed by anything other than the intended policy path.

## Options

1. **Derive the MAC from the key.** Make `node_mac` a deterministic function of
   `ed_pubkey` (e.g. a truncated hash, with the locally-administered and
   unicast bits forced), and have `verify_cert` recompute and compare. Strongest
   — impersonation becomes cryptographically impossible rather than
   policy-dependent. Breaking: it removes the operator's ability to choose a
   node's MAC, and changes every existing cert.
2. **Sign the binding explicitly and check it.** Cheaper, but it is what the
   root signature already does — this only helps if the concern is a *partially*
   trusted issuance path.
3. **Document the trust model and close as by-design.** Legitimate if the CA is
   genuinely the only trust root intended. Worth writing down either way, since
   the absence currently reads as an oversight.

Option 1 is the real fix and is a wire-format change; it should be weighed
against the fact that MACs are also operator-meaningful in configs today.

## Context

Red-team finding 4 of 4 (2026-08-22). Unlike findings 1–3 this one was never
exploited in the sim — it is a missing check, not a demonstrated attack, because
the sim's CA issues correctly by construction. Verified still present in `main`
on 2026-08-27.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-28.

The 2026-08 red-team sweep measured two consequences of this gap that are worth tracking against it — filed as wf-37 rather than restated here:

- a second CA-signed cert for a **live** member`s MAC overwrites the victim`s cached pairwise key (`cache_neighbor`, `auth.rs:1846`) → total data-plane DoS of that member (measured 0/6 delivery), untouched by the design 09 §4 proof fix;
- a misissued cert can bind a **reserved address** (broadcast/multicast/null), admitted as a verified member.

Option 1 here (derive MAC from key) subsumes the reserved-address case for free. Both are reproduced as `attack_misissued_cert_overwrites_live_member` / `attack_reserved_address_originator` in MR GitLab !150.

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-31.

## Analysis before implementing: three corrections and one open blocker

Read alongside `docs/design/09-mesh-auth-gaps.md` §5, which already carries a worked
two-layer fix (`AuthError::MacKeyMismatch` in `verify_cert` + rejecting the mismatch
at `submit_csr`/`cert issue`/`cert approve`), a repro, and the measured test churn
(67 tests). The issue is less "needs-design" than the label suggests. What follows is
what §5 does *not* cover.

### 1. "Cryptographically impossible" is overstated — the address space is 46 bits

`derive_mac` takes 6 bytes of Blake2s256 and then `force_locally_administered_unicast`
pins bit 0 and bit 1 (`libs/wayfinder-auth/src/mac.rs`). That is **2^46**, not 2^48.

Accidental collisions are a non-issue at any scale this project will see:

| nodes | P(any collision) |
|---|---|
| 100 | 7.1e-11 |
| 1,000 | 7.1e-9 |
| 10,000 | 7.1e-7 |
| 1,000,000 | 7.1e-3 |

(50% at ~9.9M nodes.)

A *targeted second preimage* is the concern. Grinding a keypair whose `derive_mac`
equals one specific victim's MAC is 2^46 expected trials, and Ed25519 public keys can
be walked incrementally (add the basepoint, keep the matching scalar) — the technique
vanity-address generators use for Tor v3 onions and Ethereum. At published generator
throughputs:

- 1e7 keys/s (multicore CPU): ~81 days
- 1e8 keys/s (single GPU): ~8 days
- 1e9 keys/s (small rig): ~20 hours

Target selection is free on top of that: every OGM broadcasts a MAC, so an attacker
harvests the medium and grinds offline, non-interactively, against whichever node they
like. 2^46 is the whole cost, not a floor.

(Rates are from published vanity-generator throughputs, not benchmarked here. The
conclusion holds at 10x either way.)

So option 1 does **not** make impersonation cryptographically impossible. What it buys
is that an attacker holding a misissued cert must *also* have spent ~2^46 grinding —
strictly better than today, where naming someone else's MAC is free, but a layer on top
of CA policy rather than a replacement for it. The description and design 09 §5's
"it would need a hash preimage" both need this qualifier, before anything is built on
the stronger claim.

### 2. Therefore: keep the `submit_csr` MAC lock after this lands

At 46 bits the issuance-side lock (`libs/wayfinder-server/src/authority.rs:1880-1905`)
is exactly the layer that makes the grind insufficient on its own. It should be
retained, not retired as redundant.

### 3. The invariant this must not erode: a MAC is an index, never an authenticator

Because the derivation is a public function of public data, a self-consistent
`(key, MAC)` pair proves nothing about who presents it. The check is a **constraint on
the issuer** — it removes even a compromised CA's freedom to bind an arbitrary address
to a key — not a proof about the holder. Authorization still comes entirely from the
root signature.

The codebase currently gets this right and it is worth keeping explicit.
`decide_access` grants the self-key tier by comparing the 32-byte handshake key
(`AuthSnapshot::own_key`), and `own_mac` is read from the router rather than the
connection, for the reason stated at `libs/wayfinder-server/src/transport.rs:1553-1560`:
the certificate is never verified on that path, "so a MAC read there would be a value
the client chose". Pinned by `a_self_key_connection_cannot_mint_for_another_nodes_mac`
(`transport.rs:4083`).

Proposed rule to adopt with the fix:

> The MAC-key derivation is a **well-formedness check on a certificate** — the same
> class as rejecting a reserved address (wf-37) — and never an authentication step. No
> code may infer a public key from a MAC, skip fetching a certificate because the MAC
> "implies" the key, or grant anything on a MAC alone.

The last clause matters for lazy cert distribution, which is where that shortcut would
be tempting.

### 4. Open blocker design 09 §5 does not cover: online enrollment renames the node

§5 accepts "key rotation at a fixed MAC becomes impossible". The larger cost is that
deriving the MAC deletes online enrollment's keep-your-address property, which is a
decision the code has already made deliberately. `bins/wayfinder-tap/src/main.rs:345-352`:

> the certificate names the MAC, rather than the seed deriving it. The two agree when
> the identity was minted whole (offline `enroll` picks the MAC its keypair derives to),
> and they deliberately do not when a node enrolled online: there the node already had
> an address its peers knew it by, and the certificate was issued for that address
> precisely so joining a mesh does not move it. Deriving here instead would rename the
> node on its first restart after enrolling and orphan the certificate it just obtained.

Three node states, and only the third is a problem:

1. **No auth** — nRF derives from FICR (`libs/wayfinder-nrf/src/identity.rs:23`), host
   uses `load_or_generate_mac` (`main.rs:110`). `verify_cert` never runs, so the rule
   does not apply. Not a blocker.
2. **Auth from a config seed** — already `load_keypair(seed).derived_mac()`
   (`main.rs:360`). Option 1 is *already satisfied* here, as it is for user certs
   (`authority.rs:1810`).
3. **Auth installed at runtime / online enrollment** — the MAC comes from the cert, on
   purpose. This is the blocker.

Resolving it means **seed-first identity on every target**: persist a seed and derive
the MAC from it, rather than minting a MAC first and acquiring a key later. On the nRF
that is not just a codec change to `MacCodec`
(`libs/wayfinder-embedded-driver/src/identity.rs`) — FICR is a public per-chip value, so
a FICR-derived *seed* would be guessable. It needs the RNG peripheral and a persisted
seed. No board wires `set_auth` today, so this constrains the future embedded auth
bring-up rather than breaking anything now — which is an argument for settling it
before that bring-up, not after.

### Suggested sequencing

1. wf-37's reserved-address check — independent, no wire change, no design. See that issue.
2. wf-37's `cache_neighbor` hardening — independent, and still useful after this lands.
3. This issue, rescoped to: seed-first identity on every target, device CSRs deriving
   the MAC the way user certs already do, and the online-enrollment rename accepted
   explicitly rather than discovered.

---

_Migrated from GitHub issue [#18](https://github.com/benj2468/wayfinder/issues/18), opened by benj2468._
