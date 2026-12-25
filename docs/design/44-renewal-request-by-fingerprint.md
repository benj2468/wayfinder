# Design: a renewal request that names its certificate instead of carrying it

**Status:** Proposed. A revision of design 24 §4.2 (implemented), and the fix
for #235. Awaiting Ben's acceptance; the implementation is one PR in the
security lane once accepted.

**Scope.** `libs/wayfinder/src/auth/renewal.rs` (the `RenewReq` body's build and
verify) and `libs/wayfinder/src/auth/mod.rs` (one domain constant, one counter).
The pinned frame lengths change in four tests outside the lane:
`wayfinder-test`'s `renewal_frame_lengths_on_the_wire_are_pinned` and the
`linksec_overhead_fragment_counts*` rows in `blue`, `ieee802154` and
`lora-link`. Design 27 §10.2's two `RenewReq` rows change with them.

**Not touched:** the `BatmanRenewReqPacket` header (`libs/batman`), the
`RenewReply` format, `VerifiedRenewal`, the driver's hand-off to the
authority, and `CertAuthority::renew_holder`. What leaves the router's auth
state after verification is the same fact it is today.

## 1. Motivation

A `RenewReq` is **283 B on the air in plaintext**: link header 14, `RenewReq`
header 9, certificate 156, nonce 16, signature 64, directed trailer 24
(measured by `renewal_frame_lengths_on_the_wire_are_pinned`). BLE refuses any
frame over `MAX_REASSEMBLED_LEN` = 270 B (`libs/blue/src/frame.rs`), and legacy
advertising cannot raise it (15 fragments × 18 B). So a board whose only route
to its authority crosses a BLE hop never renews over the mesh. It asks every
15 minutes, the link refuses every request, `CertExpiring` stands until the
certificate lapses, and the board then falls off the mesh. That happens on every
renewal, in full-cert and lazy distribution alike. No link-layer security
setting is involved: the frame is over the cap before any overhead (design 27
§10.2).

The certificate is 156 of those bytes, and the node it is sent to already
holds it. That is the whole fix.

## 2. Why the authority's router already holds the certificate

The authority must route a `RenewReply` back to the requester. On an
authenticated mesh a node has a route to an originator only after it has
verified that originator's OGM. `verify_ogm` (`auth/ogm.rs`) caches the
originator's certificate in `neighbors` when it verifies one, in both
distribution modes: from the OGM's `MembershipCert` TVLV in full-cert mode, and
through the `CertReq` fetch in lazy mode. `NeighborKeys::raw_cert` keeps the
certificate bytes. **A renewal the authority could answer is therefore a
renewal whose certificate the authority already has**, except when:

- the entry was evicted (`cache_neighbor` overwrites slot 0 when
  `MAX_NEIGHBOR_KEYS` is full; §4.3 works out what that costs on an authority
  that hears more originators than it has slots), or
- the cached certificate is not the one the requester now holds. That needs the
  requester to have installed a new certificate whose OGM the authority has not
  yet verified. It is transient, and the next OGM from the requester repairs it.

Both cases are a drop and a retry at the next poll (§4.3).

## 3. Goals and non-goals

**Goals.**

1. A `RenewReq` fits BLE's 270 B cap with margin for design 27's version-0
   SecTAG (+27 B).
2. The router at the authority proves exactly what it proves today, before
   anything reaches the authority task. That is the certificate against the
   trust anchor and the wall clock, revocation, proof of possession, the
   identity lock and the rate limit, in today's order.
3. No new trigger for traffic. A renewal never causes the authority to send a
   `CertReq` or anything else.

**Non-goals.**

- Shrinking the `RenewReply` (203 B, fits).
- #233 (a full-cert OGM carrying a revocation exceeds BLE's cap). That is a
  separate frame with a separate fix.
- Changing who decides a renewal. `renew_holder` is untouched.

## 4. Design

### 4.1 The body

```text
old (form 1, 236 B):  cert[156] ‖ nonce[16] ‖ sig[64]
new (form 2,  94 B):  requester[6] ‖ fp[8] ‖ nonce[16] ‖ sig[64]

sig = Ed25519(sk, "wf-renewreq-sig-v2" ‖ authority[6] ‖ requester[6] ‖ fp[8] ‖ nonce[16])
```

- `requester` is the requester's mesh address. The header carries only the
  destination, so the body must name the requester. Today the certificate
  names it.
- `fp` is `MembershipCert::fingerprint()` of the certificate the requester is
  running under: lazy distribution's 8-byte `CertFp`, the same function and
  label.
- `nonce` is unchanged (`RENEW_NONCE_PRF_DOMAIN`, the challenge counter).
- **The signature binds `fp`**, under a new domain `wf-renewreq-sig-v2`.
  Form 1's signature does not bind the certificate. It did not need to, because
  the certificate travelled with the request and was verified in place. Form 2
  has the certificate selected by a field a relay can rewrite, so the field must
  be signed. The new domain also keeps a form-1 signature from being presented
  as a form-2 one, and the reverse.

The frame is 14 + 9 + 94 + 24 = **141 B**, or 168 B at version 0. Fragment
counts, plaintext → version 0:

| Carrier | Form 1 (today) | Form 2 |
|---|---|---|
| BLE extended (231 B, cap 270) | ✗ → ✗ | 1 → 1 |
| BLE legacy (18 B, cap 270) | ✗ → ✗ | 8 → 10 |
| 802.15.4 (114 B) | 3 → 3 | 2 → 2 |
| raw LoRa (250 B) | 2 → 2 | 1 → 1 |

Form 2 is smaller on every carrier, so it is not a BLE-only mode. It replaces
form 1 on the build side everywhere.

### 4.2 Verification at the authority, in order

`verify_renewal_request` accepts form 2 only (§4.5):

1. Length is exactly 94, or drop (`trace!`).
2. Look up `neighbors` by `requester`. If there is no entry, drop and count
   `renewal_requests_unresolved` (§4.3).
3. `raw_cert.fingerprint() == fp`, compared in constant time, or drop and count
   `renewal_requests_unresolved`. (The fingerprint is a hash of a public
   certificate and not a secret. A constant-time compare costs nothing here and
   saves arguing the point.)
4. **Re-verify the cached certificate** with `anchor.verify_cert(raw_cert,
   self.wall)`. The cache admitted it in the past, but expiry is judged now.
   This is the step that keeps goal 2: an expired or foreign certificate is
   refused exactly as it is in form 1.
5. Revocation (`is_revoked`), the signature over the v2 message, the identity
   lock, and the rate limit, in form 1's order and for form 1's reasons.
   Proof of possession comes before the rate limiter, so a forged signature
   cannot keep a member's slot hot (design 24 §6).
6. Return the same `VerifiedRenewal` as form 1.

From here on, nothing changes: `pending_renewal`, the driver, `renew_holder`
and the `RenewReply`.

### 4.3 A miss is a drop, not a fetch

On a miss (step 2 or 3) the authority **does not** send a `CertReq` to the
requester. Three reasons:

- **The miss repairs itself.** The requester keeps flooding OGMs. Its next one
  re-caches the certificate in full-cert mode, and in lazy mode it is a
  `NeedCert` that runs the existing fetch with its existing budget. The board
  asks again 15 minutes later (`RENEWAL_POLL_INTERVAL`). A renewal window is
  about 42 hours, which is roughly 170 polls.
- **A fetch here would be triggered by an unauthenticated field.** On a miss,
  nothing in the request has been verified, because the key needed to verify
  it is the thing that is missing. A fetch would hand any sender a way to make
  the authority transmit, by naming a real originator with a random `fp`. That
  is the class of problem #197 and design 39 are about. Goal 3 rules it out.
- **It keeps the change to one file.** The fetch machinery lives on the
  routing path (`NeedCert` with a first hop). Reaching it from a
  `DeliverLocal` arm would add a new caller to it, and that is out of scope.

**The cost, and when it is more than one poll.** After a one-off eviction, a
board renews one poll late. The persistent case is an authority that verifies
OGMs from more originators than `MAX_NEIGHBOR_KEYS` (64). `cache_neighbor`
updates an entry in place when its MAC is already cached, and otherwise
overwrites **slot 0** when the table is full (`pairwise.rs`, ~L668). So the
originators that first arrived while the table had room keep slots 1–63, and
every *overflow* originator shares slot 0. An overflow board's request resolves
only if its OGM was the last overflow OGM the authority verified before the
request arrived. Form 1 has no such dependence, because it carries the
certificate.

With `K` overflow originators flooding OGMs at similar rates, a poll hits with
probability about `1/K`. Polls are 15 minutes apart, which is many OGM
intervals, so successive polls are close to independent. The chance that a
board misses all ~170 polls of its renewal window is about `(1 − 1/K)^170`:

| Overflow originators `K` | 1 | 10 | 50 | 100 | 170 |
|---|---|---|---|---|---|
| P(window lapses unrenewed) | 0 | ≈ 10⁻⁸ | ≈ 0.03 | ≈ 0.18 | ≈ 0.37 |

That is a mesh of 65 + `K` nodes all in one authority's hearing. This project's
meshes are a handful of nodes, far below 64, so `K` is 0 and the case does not
arise. It is acceptable at this scale. A mesh past about 110 nodes would need a
larger `MAX_NEIGHBOR_KEYS` at the authority anyway: an overflow originator's
pairwise keys and data plane already churn in that same slot today, which is a
worse problem than its renewal.

*Since wf-k3y5* a full table no longer reuses slot 0 alone. It displaces the
entry cached longest ago among those whose neighbor is not in use, so all
originators the authority exchanges no directed frames with share the slots
left over, and the odds above are a worst case.

**Observing it.** `OgmAuth::cert_store_occupancy` (`pairwise.rs`, ~L55)
already reports that the table is full. It cannot say whether a full table is
costing anything. `renewal_requests_unresolved` (§6) counts the renewals that
were actually lost to it, which is the number an operator acts on.

### 4.4 The board side

`build_renewal_request` writes form 2: `self.cert.node_mac`,
`self.cert.fingerprint()`, the nonce, and the v2 signature. Everything around
it stays: `outstanding_renewal`, the counters, the pacing, and the
unproven-hop rule in `poll_renewal`.

### 4.5 Migration: drop form 1 at once

**Who sends form 1 today.** Only a node whose shell calls
`poll_due_renewal` (`wayfinder-driver-core`): the embedded driver, and the tick
driver behind the simulator and `wayfinder-test`. A host node renews over its
management API instead (design 24 §3), so `wayfinder-tap` deployments (the
Jetson, the cloud CA, the docker nodes) never send a `RenewReq`. In practice
that leaves the development boards on Ben's desk. Each of them is reflashed
whenever its firmware changes, and the sim and tests are rebuilt with the
change itself.

**So the verifier accepts form 2 only**, from the same PR that changes the
builder. A body that is not exactly 94 B is dropped (`trace!`), including a
236 B form-1 body. That removes the length dispatch, the legacy counter, its
proto field, and the follow-up removal issue a transition window would need.

**The cost** is a board that is not reflashed. Once the authority is upgraded,
such a board's form-1 requests are refused. Its certificate lasts seven days
and its renewal window opens about 42 hours before expiry, so it must be
reflashed within roughly five days of the authority's upgrade, plus the
window. Otherwise it lapses, and recovery is an operator at its serial port
(design 24 §5.2). The rule for Ben: reflash every board when the authority is
upgraded.

**If Ben would rather keep form 1 for a while**, the window needs an end that
can be checked, not "one release": this repository has no releases. In that
case the verifier dispatches on length (236 vs 94, both exact), counts form 1
in `renewal_requests_legacy_form` as a **router accessor only** (no proto
field: wire surface for a fact meant to be deleted would outlive the fact), and
form 1 is removed once that counter reads zero on every authority Ben runs for
one full certificate lifetime (seven days). After that, any board still on
form 1 would have lapsed already. §6.1 asks Ben to choose.

The new signature domain keeps a form-1 signature from being presented as a
form-2 one, whichever choice is made.

## 5. Security

**Threat model.** The `RenewReq` crosses relays that may be hostile members or
outsiders who can inject frames. It is addressed to the authority's router,
which forwards a verified fact to the authority task.

**What an attacker can do after the change, compared with today:**

- **Rewrite `fp` or `requester` in transit.** The signature check fails (both
  are signed), or the lookup misses and the request is dropped. Either way the
  result is a dropped request, which a relay can already cause by not
  forwarding. Nothing new.
- **Replay a captured form-2 request.** Same as form 1 (design 24 §5.3). At
  worst the holder gets a re-issue of its own certificate, and the rate limit
  applies.
- **Send form-2 requests naming arbitrary addresses as an outsider.** On a
  miss this costs the authority a table scan and a hash, and no signature
  check. That is less work than form 1, where an outsider's request costs
  a certificate verification. An outsider can also score a hit, because the
  fingerprint is public (lazy-mode OGMs carry it). A hit costs two Ed25519
  verifications: the cached certificate in step 4 and the request signature in
  step 5. That is the same as form 1's worst case, an outsider replaying a
  member's public certificate with a garbage signature, which also costs a
  certificate verification and a signature verification. No traffic is sent in
  response (§4.3).
- **Present an evicted or expired member's identity.** Step 4 re-judges
  expiry against the wall clock, and step 5 checks revocation, as form 1 does.
  Holding a cached certificate is never treated as a verdict.

**What it removes:** the certificate no longer travels in the request. It is a
public document, so this hides nothing, but it removes 142 B per request from
every hop of every carrier.

**No new cryptographic construction.** Ed25519 over a domain-separated
message, and the existing Blake2s fingerprint, used as a selector. Collision
resistance of 8 bytes among legitimate certificates is enough here, as it is
for lazy distribution, because the selected certificate is re-verified (step 4)
and the signature is checked against its key (step 5).

## 6. Observability

- `renewal_requests_unresolved` (router, `u64`, saturating). Form-2 requests
  dropped at the authority because it holds no matching certificate. A steady
  rise means the authority's `neighbors` table is too small for the mesh, or a
  requester's OGMs are not reaching the authority.
It is an `OgmAuth` accessor exposed through `CentralRouter`, as the existing
`renewal_requests_sent` is. It is a permanent signal, not a transition aid, so
the implementing PR wires it to the management API through `add-metric`, next
to the existing renewal counters. That puts the PR on `wayfinder-protos`, which
waits for Ben in any case.

If Ben chooses the transition window in §4.5, `renewal_requests_legacy_form`
is added as a router accessor and is not put on the wire.

### 6.1 Decisions for Ben

1. **Drop form 1 at once, or keep it until a checkable end?** Recommended:
   drop it at once (§4.5). Only the development boards send it, and they are
   reflashed with every firmware change. The cost is one rule: reflash every
   board when the authority is upgraded. The alternative keeps form 1 until
   `renewal_requests_legacy_form` reads zero on every authority for seven
   days, at the price of a second verify path, a counter and a removal
   issue.
2. **Is a miss a drop, or does it trigger a fetch?** Recommended: a drop
   (§4.3). Only a fetch would make the first poll after an eviction succeed,
   and it would give outsiders a trigger for traffic.

## 7. Alternatives considered

- **Drop the nonce instead (283 → 267 B).** That fits plaintext BLE with 3 B
  to spare and is over the cap at version 0 (294 B). The nonce is also what
  makes two requests from one board distinguishable. Rejected.
- **Carry the identity key instead of the certificate**
  (`ed_pubkey[32] ‖ nonce ‖ sig`, 112 B body), and let `renew_holder`'s
  holder record stand in for the anchor check. That moves membership proof off
  the router and onto the authority task. Any outsider with a fresh key would
  then reach the authority channel, which form 1's anchor check exists to
  prevent (design 24 §6, "cheapest refusals first"). Rejected.
- **Name the certificate by address alone (no `fp`, 86 B body).** That is
  smaller by 8 B. But the request would no longer say which certificate it
  speaks for, so a stale cache entry would be judged in place of the one the
  board holds. The 8 bytes buy a fail-closed mismatch instead of a silent
  substitution. Rejected.
- **Raise BLE's reassembly cap.** Not available for legacy advertising
  (15 × 18 B) without changing design 07's coherence rule (design 27 §10.2).
  Rejected.
- **Fragment the request above the link.** That would be a second
  fragmentation layer for one frame type that is sent a few times per
  certificate lifetime. Rejected.

## 8. Failing tests to write first

In `libs/wayfinder/src/auth/renewal.rs`:

1. `a_renewal_request_fits_ble_with_the_link_layer_overhead`. A body from
   `build_renewal_request` is 94 B, and header + body + trailer + link header
   + 27 ≤ 270.
2. `a_renewal_request_names_its_certificate_by_fingerprint`. The body's first
   6 B are the requester and the next 8 are `cert.fingerprint()`.
3. `a_fingerprint_request_verifies_against_the_cached_certificate`. The
   authority has cached the board's certificate (through `verify_ogm`), and the
   request verifies to the same `VerifiedRenewal` that form 1 gives.
4. `a_fingerprint_request_for_an_uncached_requester_is_dropped_and_counted`.
   It is dropped, `renewal_requests_unresolved` is 1, and nothing is sent
   (no in-flight `CertReq`).
5. `a_fingerprint_request_naming_a_stale_certificate_is_dropped`. The cached
   certificate's fingerprint differs from `fp`, so it is dropped and counted.
6. `a_rewritten_fingerprint_fails_the_signature`. The relay rewrites `fp` to
   a value the authority does have cached for that requester (the requester
   renewed and both certificates are valid), so the signature fails.
7. `a_cached_certificate_that_has_expired_is_refused`. Step 4 refuses it
   even though the cache holds it.
8. `a_form_one_body_is_refused` (§4.5). A well-formed 236 B form-1 body from
   a valid member is dropped and the authority task sees nothing.
9. `a_signature_under_the_old_domain_does_not_verify`. A form-2 body signed
   over the same fields under `wf-renewreq-sig-v1` (the form-1 domain) is
   refused. This tests the domain separation.

If Ben chooses the transition window instead, test 8 becomes
`a_form_one_request_still_verifies_and_is_counted_as_legacy`.

Existing tests stay green: revocation, the rate limit, a forged signature not
consuming the rate slot, and the unproven-hop rule.

Outside the lane, the pinned lengths move: `RenewReq` 283 → 141 in
`renewal_frame_lengths_on_the_wire_are_pinned`, and the BLE rows in `blue`
go from `[None, None, None]` to fitting.

**#235's end-to-end test lives in `wayfinder-test`**, not in `blue`. A renewal
runs end to end only where a shell calls `poll_due_renewal`, and in the host
test suite that is the tick driver behind `TestRouter`. `blue`'s tests drive
one `BleLink` against a `FakeAdvertiser` and have no router at all.
`LinkTestRouter`, which does take a real `LinkT`, runs the tokio driver, and
that shell never renews over the mesh (design 24 §3). The test reuses
`renewing_pair` (`integration_tests.rs`, ~L4287) over a switch port that refuses
what BLE refuses:

10. `a_mesh_renewal_completes_over_a_ble_sized_link`. The pair's switch ports
    drop any frame longer than `blue::MAX_REASSEMBLED_LEN`. After one renewal
    poll and `settle()`, `renewal_replies_accepted` is 1. Today it is 0,
    because the 283 B request never crosses.

It needs three small out-of-lane changes, each listed in the implementing PR:

- `Switch`'s `PortConfig` gains `max_frame_len: Option<usize>`. A longer frame
  is dropped on ingress with `trace!("drop: frame exceeds port limit")`, the
  way a link refuses a frame over its reassembly cap. Default `None`, so no
  existing test changes.
- `blue` makes `MAX_REASSEMBLED_LEN` public and re-exports it from its crate
  root (today it is `pub(crate)` in the private `frame` module).
- `wayfinder-test` takes `blue` as a dev-dependency with
  `default-features = false`, so it does not pull in BlueZ. The test then
  reads the cap from `blue` itself, and cannot drift from it.

The `verify_ogm` fuzz target does not cover this body. The implementing PR
adds a `verify_renewal_request` target under `libs/wayfinder/fuzz/`, per the
lane's rule that every parser of remote input gets one.

## 9. Key file map

- `libs/wayfinder/src/auth/renewal.rs`: `build_renewal_request` (~L128),
  `renewal_signed_message` (~L163), `verify_renewal_request` (~L201).
- `libs/wayfinder/src/auth/mod.rs`: `RENEW_REQ_SIG_DOMAIN` (~L324, add the v2
  domain beside it), `NeighborKeys::raw_cert` (~L593), the counter fields.
- `libs/wayfinder/src/auth/pairwise.rs`: `cache_neighbor` (~L635), for the
  eviction rule §2 relies on.
- `libs/wayfinder-auth/src/cert.rs`: `MembershipCert::fingerprint` (~L200).
- `libs/wayfinder-test/src/integration_tests.rs`:
  `renewal_frame_lengths_on_the_wire_are_pinned` (~L4681).
- `libs/blue/src/frame.rs` (~L862, ~L925), `libs/ieee802154/src/lib.rs`
  (~L932), `libs/lora-link/src/lib.rs` (~L616): the `RenewReq` rows.
- `docs/design/27-link-layer-encryption.md` §10.2: the `RenewReq` rows and the
  paragraph that cites #235.
