# Design: Four gaps in mesh authentication, found by adversarial simulation

**Status:** Implemented — every gap this document tracks has shipped. Each was
a separate, independently landable change; the document exists so they could be
taken one at a time without re-deriving the analysis, and it is kept as the
record of *why* each was fixed the way it was. Gaps 1, 2, 3 and **4** shipped,
as did §7's observability, the three later findings logged in §8.7–§8.9, and
both findings from the 2026-08 sweep (§8.10, §8.11). The instrument that found
them all shipped in MR !113 (`sim/scenarios/red_team.py`).

Read the per-section notes before changing any of this code: several of the
fixes have an obvious-looking simplification that was measured and rejected, and
each says which.

> **§4 supersedes part of §2 and §3.** A second round of measurement showed
> gaps 1 and 2 to be one bug, and neither section's proposed fix closes it.
> Read §4 before implementing either.
>
> **§4's fix has since shipped**, closing gaps 1 and 2 together. §4's
> "Implementation notes" record four things the build surfaced that the design
> did not predict; the fourth is the proof-starvation scare, which was a
> mismeasurement rather than a gap.

**Where the red team stands.** It runs 76 attacks and reports **61 held, 7 by
design, 8 gaps**. The wormhole (#121, §4's "Residual: wormhole") was the first
gap, measured as a blackhole, and design 36 holds it except where the honest way
reads TQ 0 after few hops: because one of its links is poor, because the
outsider forges an advert that says so, or because both her radios hear relays of
a longer way and those tell each other so. Those are three of the seven, and need a
mark on the wire (wf-rjwp, design 36 §11.2). A fourth is the same wormhole beside
honest links that lose a fifth of their frames: it is caught, but in about one run
of ten it keeps the route for longer than the case allows (wf-7acx). An outsider
naming a fresh originator in every lazy-distribution OGM was the second, and
design 39 holds it (#197, §8.13). An outsider
jamming one member through a revocation's flood was four more, one for each
kind of jammer, and design 68 holds them (#296, §8.14). On LoRa one
victim in 200 still lacks the revocation 125 s after the jam, and the slowest of
1,000 learned it after 201 s. A
captured member that relays adverts and drops data (§8.15), which no
control-plane check can see, was the fifth: delivery reports name it (design 46)
and design 71 now moves the route off it. Where nothing is tracked, nothing names
it, and that is the sixth gap. The fifth is the same captured member holding
every frame for a second instead (§8.15): nothing is lost, so a delivery count
passes it too, and nothing in the mesh measures latency. The seventh is that
member repeating a recorded packet to the destination's host (§8.16, wf-7yh3).
The eighth is the price of design 71's move: a captured relay that all of a
flow's reports cross drops them to take the flow, then drops part of it, and
the built router loses more of that flow than design 71 accepted (62 to 63%
against 75%, both means to 730 s) (§8.16,
wf-c8vn). The same
outsider naming one originator whose fingerprint changes every frame (#194) is
held since the fetch stopped restarting on a fingerprint change. The seven "by
design" verdicts are not gaps in waiting: they are properties this mesh
deliberately does not claim (no confidentiality; a revocation stamped in the
same second as the certificate it cancels resolving toward revoked; an
unbounded certificate lifetime being accepted while active revocation remains
the backstop; no availability against a transmitter that spends the air, §8.13;
a wormhole that carries over a quarter of the data keeping the route, design
36 §11.2; and two ways for a captured member to have an honest one named in a
delivery alarm, §8.16). Each is argued where it is reported.

`sim/tests/test_red_team.py`'s `BASELINE` is the authority on that count. A
regression flips a verdict in `red_team.py` and fails `BASELINE`; a new finding
is added to both and gets a section here.

**Scope:** `libs/wayfinder/src/auth.rs` (`OgmAuth`: OGM verification, the
neighbor-key cache, the directed-frame tag path), `libs/wayfinder-auth`
(`verify_cert`, `AuthError`), `libs/wayfinder-server/src/authority.rs`
(`submit_csr`), `bins/wayfinder-ctl/src/cert.rs` (offline `issue`/`approve`),
and — for gap 2 only — `libs/batman/src/wire.rs` (`TvlvType`) plus every
driver shell that supplies a clock, plus — for §4 — `libs/batman/src/engine.rs`
and `libs/wayfinder-driver-core`. No change to `LinkT`/`FrameIo` or to
`MembershipCert`'s layout. (§4 *did* change the routing engine's path
selection, which the original scope ruled out; see §9's file map.)

> **`auth.rs` is now `auth/`.** Every `libs/wayfinder/src/auth.rs` path and
> line number below is as of this design. That file was split one-file-per-
> exchange during MR !191 — `auth/{mod,ogm,pairwise,revocation,proof,
> distribution,renewal,paths}.rs` — and `OgmAuth` now builds its own
> control-plane frames rather than leaving `CentralRouter` to assemble them.
> The reasoning in this document is unaffected; only the addresses moved. See
> `libs/wayfinder/CLAUDE.md` for the current map.


**Threat model, restated up front.** Wayfinder buys *authenticity* and *mesh
segregation*. It never buys confidentiality — payloads are not encrypted, and a
listener in radio range reads them whether or not the mesh is authenticated.
None of the gaps below are about secrecy; they are about an outsider affecting
routing, or a member outliving its credential.

---

## 1. Motivation

`sim/scenarios/red_team.py` classifies each attack from measured router state.
At the time of writing it ran ten: five held, one succeeded by design (passive
eavesdropping), four were gaps. It now runs 14 — see the status note above.

| # | Gap | Impact | Severity |
|---|-----|--------|----------|
| 2 | OGM replay against a receiver with no prior state | **Interception** + blackhole | **Critical** |
| 1 | Unauthenticated OGM relay poisons the route table | Silent blackhole (availability) | High |
| 4 | Certificate MAC is not bound to its key | Impersonation, reachable via the shipped CSR path | High |
| 3 | Certificate expiry does not evict a cached neighbor | Lapsed member keeps link-local data plane | Medium |

They are not independent — and they are less independent than first written.
§2 and §3 originally proposed freshness (a time bucket) for gap 2 and a per-hop
forwarder signature reusing it for gap 1. **§4 shows gaps 1 and 2 to be a
single bug that neither mechanism closes**, and replaces both with one fix.
Gaps 3 and 4 are orthogonal; gap 3 is done.

Every claim below was verified empirically against the real router, not
inferred from reading the code. The reproducing test is named for each.

---

## 2. Gap 2 — OGM replay (critical)

> **Partly superseded by §4.** The mechanism below is real, but the scope
> ("a receiver with no prior state") is too narrow and the proposed fix (a time
> bucket) does not close the attack. §4 has the measurement and the replacement.

### What happens

`OgmAuth::signed_message` covers `SIG_DOMAIN ‖ orig ‖ seqno ‖ cert_bytes`. It
binds **no freshness** — no timestamp, no nonce. Replay protection is the
receiver's per-originator sequence-number state, so it protects only a receiver
that *has* such state.

Against a receiver that does not — a node that just booted, or one out of the
real originator's radio range — a single captured OGM, replayed verbatim, is
accepted. The victim then:

1. installs a route to the absent originator,
2. **admits it as a verified neighbor**, caching the cert the replay carried,
3. derives a pairwise key from that cert, and
4. **emits real application payloads onto the attacker's link**, tagged for an
   originator that is not there.

Step 4 is what makes this critical rather than merely a phantom route. The
attacker cannot forge the tag, but payloads are not encrypted, so it reads
them — and the real originator never sees the traffic. Interception *and*
blackhole, from one captured broadcast and no credential whatsoever.

Reproduced by `test_a_captured_signed_ogm_replays_against_a_node_with_no_prior_state`
(`sim/tests/test_adversary.py`).

Also confirmed: `ttl` and `tq` are outside the signature (deliberately — they
are per-hop mutable) and can be rewritten freely on a replay. This is a
*documented* exclusion and is mitigated by the engine's TQ clamp against
locally-measured link quality (`auth.rs`, `signed_message`'s doc); it is noted
here only so it is not re-discovered as a separate finding.
`test_tq_and_ttl_are_mutable_but_the_signed_identity_fields_are_not` pins both
halves.

The lazy-cert design doc (`implemented/01-lazy-cert-distribution.md` §"Rotation/replay")
states that replaying an old `(fingerprint, OGM, sig)` triple is "bounded by
existing OGM seqno replay protection and by cert validity windows". That is
true only for a receiver that already holds newer seqno state. The bound that
actually applies to a fresh receiver is the **certificate lifetime** — 24 h in
the simulator's default, and whatever `cert_ttl_secs` the provider is
configured with in a deployment.

### Proposed fix — bind a coarse time bucket into the OGM signature

Mirrors the mechanism `augment_keepalive`/`verify_keepalive` already use in
this same file, which exists for exactly this reason ("bounds how long a
captured, genuinely signed heartbeat can be replayed").

Extend the `TvlvType::OgmSig` (`0x81`) value from `[sig:64]` to
`[bucket:8][sig:64]`, and change the signed message to:

```
SIG_DOMAIN ‖ orig ‖ seqno ‖ bucket ‖ cert_bytes
```

where `bucket = now_unix / OGM_BUCKET_SECS`, big-endian. A receiver rejects an
OGM whose bucket is outside `[current - OGM_TOLERANCE_BUCKETS, current]`.
Replay is then bounded to `(OGM_TOLERANCE_BUCKETS + 1) * OGM_BUCKET_SECS`
instead of the certificate lifetime.

The length change is self-enforcing as a flag day: the existing
`if sig_bytes.len() != SIG_LEN` check rejects the old 64-byte form, and an old
node rejects the new 72-byte form the same way. No version negotiation is
needed, but every node on a mesh must cut over together.

### The open question this is blocked on

**Where does a node get wall-clock time?**

Freshness binding makes OGM *acceptance* depend on cross-node clock agreement.
Today the wall clock is used only for certificate-window checks, so a node with
a bad clock fails a narrower set of cases.

- **Host** — fine. `wayfinder-driver`'s `refresh_auth_clock`
  (`driver.rs:277`) feeds `epoch_unix + now` from the system clock.
- **Tick/simulation** — fine. `Driver::set_epoch_unix`.
- **Embedded — there is no wall clock at all.** `wayfinder-embedded-driver`
  never calls `auth.set_time()`; its `Clock` is monotonic only, and the code
  says so explicitly at `libs/wayfinder-embedded-driver/src/lib.rs:467`: *"No
  `.with_epoch_unix(...)`: `Clock` (above) is monotonic only, with no
  wall-clock source to supply one from."* An nRF52840 has no RTC battery and
  no NTP.

So the question to settle before implementing gap 2 is: **how does an embedded
node learn unix time, and what does it do before it has?** Options, none yet
chosen:

1. **A `SetTime` management RPC** (or fold it into `SetAuth`), with the node
   holding monotonic offset from the last set. Requires a management
   connection at boot; a node that boots unattended has no time until one
   arrives.
2. **Timestamp distribution over the mesh itself** — e.g. the bucket in a
   verified OGM *is* a time source. Circular for the first OGM, and trusting
   peers for time is a trust-boundary decision of its own (a lying member can
   shift a victim's clock and thereby its replay window).
3. **Accept a monotonic-only fallback for embedded**: skip the freshness check
   when `now_unix == 0` ("clock never set"), preserving today's behavior on
   embedded and hardening only nodes that have a clock. Simple, but leaves
   exactly the constrained nodes least able to notice an attack unprotected,
   and gives an attacker a reason to *prevent* clock sync.
4. **Persist a monotonically-advancing "highest time seen"** in
   `wayfinder-storage`, so a node at least never goes backwards across a
   reboot. Bounds replay to "since the node last had a good clock" rather than
   absolutely.

This is a genuine trust/deployment decision, not a coding one, which is why it
is called out rather than settled here.

---

## 3. Gap 1 — unauthenticated OGM relay (high)

> **Partly superseded by §4.** The `SenderSig` fix below exempts `src == orig`,
> which is precisely the attacker's case in §4. Its "what does *not* fix it"
> subsection still stands, and generalises.

### What happens

An OGM's link-layer sender becomes the **next hop** for that OGM's originator.
Nothing in the OGM attests to the sender: the signature covers the originator,
and BATMAN's forwarding model has every relay re-flood a member's OGM under its
own source address.

So an outsider holding no credential at all can capture a member's genuine,
correctly-signed OGM and re-flood it under its own MAC. Victims install a route
to that member **with the outsider as next hop**.

It is *not* interception, and the reason matters: the victim has no verified
cert for the outsider, therefore no pairwise key, so `plan_dispatch` drops the
frame rather than emitting it unauthenticated. Traffic is discarded at the
source. The result is a **silent blackhole** — `has_route` reports success, and
sends vanish with no counter anywhere recording it.

Reproduced by `test_an_outsider_can_relay_a_members_ogm_but_cannot_carry_its_traffic`
(`sim/tests/test_adversary.py`).

### What does *not* fix it

A first attempt gated `verify_ogm` on the sender being a cached, unexpired
member (`src == orig || live_neighbor(src).is_some()`). **This is
insufficient**: the check is a lookup keyed on a MAC the attacker writes into
the frame header, with nothing binding the header to key possession. The
attacker spoofs any member's MAC the victim has already cached and is admitted.
Verified — the bypass reproduced as a passing test before that work was
reverted. Recorded here so it is not re-attempted.

It is a cheap *necessary* condition, and worth keeping as part of a real fix,
but it must not ship as the fix.

### Proposed fix — a per-hop sender attestation

A per-frame proof from the forwarder. It has to be a signature: an OGM is
broadcast one-to-many, so a pairwise tag (which is how the directed data plane
solves the same problem) cannot cover it.

New `TvlvType::SenderSig` (`0x84`), value `[sig:64]`, written by the
*transmitting* node and **rewritten at each hop**:

```
FWD_SIG_DOMAIN ‖ sender_mac ‖ orig ‖ seqno ‖ bucket
```

reusing gap 2's `bucket` from the `OgmSig` TVLV — one freshness clock per
frame, two signatures over it. Without the bucket the forwarder signature is
itself replayable and the attack returns.

Verification rule:

- `src == orig` → no `SenderSig` required; the originator's own signature
  already attests the sender. This is also the bootstrap case, so a node can
  still learn a first neighbor.
- `src != orig` → require a `SenderSig` verifying against the cached cert for
  `src`, which must be unexpired and not revoked.

Costs, stated plainly:

- **+68 bytes on relayed OGMs only** (64-byte value + 4-byte TVLV header).
  First-hop OGMs pay only gap 2's +8.
- **One Ed25519 signature per forwarded OGM per node.** On a Cortex-M4 that is
  order 1–2 ms; on a node relaying for several neighbors this is a real load
  and should be measured before committing.
- **LoRa/802.15.4 payload budget.** An 802.15.4 frame is 127 bytes total and a
  RYLR998 fragment carries 164 usable bytes; OGMs already fragment. With lazy
  cert distribution (fingerprint rather than full cert) a relayed OGM goes from
  roughly 112 to roughly 196 bytes. Without it, from roughly 260 to 344. This
  makes lazy cert distribution close to a prerequisite on constrained links.

**Explicitly rejected:** having a relay *replace* the originator's signature
with its own. That collapses the model from originator-authenticated to a
transitively-trusted chain — a single compromised member could then invent
originators. The forwarder's credential must be additive.

### What this does not fix, and cannot

A **compromised member** — one holding a valid certificate — can do all of this
legitimately: relay OGMs, win the next-hop contest with a genuinely strong
link, and then silently discard everything. No signature scheme prevents that,
because every step is something a well-behaved relay also does. Detecting it
needs forwarding verification (a watchdog, or end-to-end delivery feedback),
which this codebase has deliberately kept out of the link abstraction
(`LinkT` is fire-and-forget; see the "minimal link abstraction" decision).
Worth stating so the ceiling of gaps 1 and 2 is not overestimated: they raise
the bar from *no credential* to *a valid credential*, which is exactly what
revocation is then for.

---

## 4. Gaps 1 and 2 are one bug — and neither proposed fix closes it

Added after §2 and §3 were written, from a second round of adversarial
measurement. It supersedes part of both. Read it before implementing either.

### The measurement

`test_a_replayed_ogm_cannot_take_an_established_route` (renamed from
`test_a_replayed_ogm_hijacks_an_established_route_and_blackholes_it` when the
verdict flipped)
(`sim/tests/test_adversary.py`, parametrised `verbatim` / `tq_maxed`) runs
`hq — relay — {victim, eve}`, where the victim's only real path to hq is
through the relay. Eve holds no credential. She re-emits the freshest OGM she
has heard under **hq's spoofed link-layer source**, four times a second.

Measured, deterministically, on a victim whose route is live and converged:

| | before | after 30 s of replay |
|---|---|---|
| `best_next_hop` for hq | relay | **hq's own MAC** |
| traffic to hq reaching the hq–relay link | — | **none** |

Three consequences that contradict what §2 and §3 assume:

1. **Replay is not confined to a receiver with no prior state.** The engine
   accepts a same-seqno copy as well as a newer one
   (`libs/batman/src/engine.rs`, `handle_ogm`'s seqno banding — equal, not just
   greater, so a same-seqno copy via a second neighbour registers as an
   alternate path; that is how a redundant mesh learns its backup route). An attacker therefore never needs to advance the seqno she
   cannot sign — she replays the *current* one, heard for free off the same
   flood.
2. **She needs no field manipulation at all.** The `verbatim` parametrisation
   alters not one byte — not the unsigned TTL, not the unsigned TQ — and still
   takes the next hop, because every accepted copy refreshes `last_heard` while
   the incumbent is refreshed only on real OGMs. Maxing TQ (`tq_maxed`) merely
   makes it immediate rather than eventual.
3. **This one is *not* the "silent blackhole" of §3.** Spoofing the
   originator's MAC rather than her own means the next hop is a verified member
   whose pairwise key the victim holds — so the `plan_dispatch` gate that saves
   §3 from being interception *passes*, and the victim really transmits. The
   same probe with Eve's own source confirms the contrast: next hop stolen in
   both cases, frame emitted only when the source is spoofed.

### Why §2's time bucket does not fix it

Binding `bucket` into the OGM signature bounds how *old* a replayed OGM may be.
Eve replays the **current** OGM, so she is always inside the freshness window,
whatever its width. The bucket closes the stale-OGM-at-a-fresh-receiver case §2
describes and nothing more. It remains worth doing; it is not a fix for this.

### Why §3's `SenderSig` does not fix it either

§3's verification rule carves out exactly the attacker's case:

> `src == orig` → no `SenderSig` required; the originator's own signature
> already attests the sender.

Eve's whole move is to set `src == orig`. She drives straight through the
carve-out. The carve-out cannot simply be deleted, because it is also the
bootstrap case — a node with no neighbours must be able to learn a first one.

**So gaps 1 and 2 are not two bugs with two fixes. They are one bug**: the
signature authenticates the *originator's identity*, but the routing table
stores a claim about a *link* ("`orig` is reachable via `frame.src`"), and
nothing about the forwarder is ever checked. Spoof `src = orig` and the claim
is "hq is reachable via hq"; use `src = self` and it is "hq is reachable via
eve". Neither is verified, because no claim about the forwarder ever is.

Cryptographically: the OGM authenticator is publicly verifiable — it must be,
for one-to-many flooding — over static content. **A public authenticator over
static content is inherently replayable**, so possession of it proves nothing
whatsoever about the possessor.

### Three fixes ruled out by measurement

Recorded so none is re-attempted. §3 already records a fourth (the
`live_neighbor(src)` lookup), and it failed for the same reason as (c): a
lookup on an attacker-written MAC is not proof of possession.

- **(a) `>` instead of `>=` for installing a new path.** A speed bump, not a
  fix: Eve replays seqno N+1 on hearing it, before the legitimate copy arrives.
  Hers is then the strictly-newer one and the legitimate copy lands as `==` and
  merely refreshes. She is one hop closer to the victim than the relay is, so
  it is a race she is favoured to win.
- **(b) A timestamp in the OGM signature.** See above — always in-window.
- **(c) Gating route selection on keepalive-proven liveness.** The keepalive
  has the *same* defect: `augment_keepalive` signs
  `KEEPALIVE_SIG_DOMAIN ‖ src_mac ‖ bucket` — public, static — so it proves
  "Alice existed recently, somewhere", never "Alice is at the other end of this
  link, now, talking to me". It cannot fix a flaw it shares. Its documented 60 s
  bound (`(KEEPALIVE_TOLERANCE_BUCKETS + 1) * KEEPALIVE_BUCKET_SECS`) does not
  even bite against an attacker adjacent to a *live* originator: in
  `Alice — Eve — Bob` with Alice out of Bob's range, Eve receives a fresh
  keepalive every interval and sustains the spoof indefinitely.

### What the data plane already got right

`verify_directed` (`auth.rs:651`) has both properties the control plane lacks:

- a **receiver-bound** authenticator — a pairwise X25519 key, so a tag for Bob
  is meaningless to Carol, and Eve, holding no key, cannot produce one at all;
- **receiver-controlled freshness** — a per-neighbour strictly-monotonic
  receive counter (`accept_recv_counter`), with `next_send_counter` failing
  closed rather than reusing a value, "since a `(key, counter)` reuse with the
  static pairwise key would make tags replayable".

That is IPsec's SA model, implemented correctly, already in this tree. The
control plane never got it because an OGM is broadcast one-to-many and a
pairwise tag does not broadcast.

The IPsec comparison is worth stating precisely, because the OGM seqno *looks*
like an anti-replay counter and is not one. IPsec's per-SA sequence number
(RFC 4303 §3.4.3) works because the integrity key is pairwise-secret, so a
counter value is unforgeable, **and** because the window is initialised by a
live IKE handshake with nonces and DH, which proves the peer is present *now*.
The counter maintains freshness; it never creates it. Wayfinder has the counter
with no handshake underneath it — hence a receiver with state is protected and
a receiver without has nothing.

### The fix: split the two claims

The OGM currently conflates two claims that have different audiences.

- **"`orig` is a member, and this is its seqno N"** — genuinely one-to-many.
  Keep the public signature exactly as it is. No wire change, no extra bytes on
  a 164-byte LoRa fragment.
- **"`orig` is reachable through me"** — only ever acted on for the *chosen*
  next hop, and next-hop changes are rare. Verify it **pairwise, on demand**:
  before promoting a new `best_next_hop`, challenge the proposed neighbour with
  a fresh nonce and require a `frame_tag` response under the pairwise key.

Eve cannot answer (no key), cannot replay an old answer (the nonce is fresh and
receiver-chosen), and cannot reuse another node's answer (the key is pairwise).
In the dead-originator case there is nothing to answer at all, so the route
drops.

Two design notes that follow from the costs in §3:

- **Tag, do not sign.** A signed nonce costs an Ed25519 sign per challenge per
  neighbour per interval (order 1–2 ms each on a Cortex-M4, per §3's own
  estimate) plus a verify. `frame_tag` is 16 bytes, symmetric, microseconds,
  and already in the tree.
- **Do not run it at keep-alive rate.** It is load-bearing at exactly one
  moment: promoting a new next hop. Block *that*, then refresh the incumbent
  slowly. A continuous per-neighbour challenge is O(neighbours) of extra
  traffic on every link every interval, which runs straight into LoRa
  duty-cycle limits — the same budget pressure that makes §3's +68 bytes per
  relayed OGM painful.

### Residual: wormhole

Challenge-response proves "the holder of `orig`'s key is reachable from me
*somehow*", not "is one hop away". Eve can relay the challenge to a live hq and
pass the answer back, and the victim will believe hq is adjacent.

Accept it, for a reason worth stating: she must then relay continuously and in
both directions, and **if she relays honestly she is a working route** —
traffic flows, which is not the attack. The moment she stops relaying in order
to blackhole, the next challenge fails and the route drops. Eliminating
wormhole needs distance bounding, which is RTT-based and hopeless on LoRa,
where modulation latency dwarfs propagation. This is the right stopping point:
it converts a free, silent, permanent blackhole into an attack that requires
sustained active relaying and delivers traffic while it runs.

> **The second half of that argument was wrong, and design 36 fixes it.** She
> need not stop relaying to blackhole. She can carry the challenges and swallow
> only the data, and the proof keeps passing. The proof's answer now reports how
> much of the challenger's data arrived, and a neighbour that received under a
> quarter is refused. She still keeps the route where the honest way looks given
> up, reading TQ 0 after few hops (wf-rjwp, design 36 §11.2).
>
> **Residual: a jammer can use the refusal.** One who jams an honest link's data
> for one judged round, 16 frames or more, has that neighbour refused for 10
> advert intervals, and up to 320 if she repeats it: 5 minutes to 2.8 hours at
> the default 32 s. Its traffic takes another way meanwhile if there is one, and
> stays on that neighbour if not (design 36 §11.5).

### The MACsec relationship

This is MACsec-shaped, and the resemblance is exact rather than loose. IEEE
802.1AE is hop-by-hop link-layer integrity with a SecTAG carrying a
receiver-tracked Packet Number and a replay window per secure association —
that is "authenticate the forwarder", which is precisely the missing X above.
The challenge-response above is a narrow, routing-layer instance of what
MACsec provides generally at the link layer.

**What per-link authentication would subsume.** All of the above, plus
something challenge-response structurally cannot reach: `tag_directed_into`
(`libs/wayfinder-driver-core/src/lib.rs:196`) skips any multicast destination —
"Broadcasts/OGMs (a multicast dst) are signed instead" — but only OGMs actually
carry a signature, so **flooded `Bcast` frames are authenticated by nothing
today** (the scope note at the head of `auth.rs` says as much). Pairwise tags
cannot cover broadcast; a per-link group key can. That is the strongest
argument for going there eventually.

**Two reasons it is not simply "MACsec will solve this later".**

1. *It only helps on links that have it.* Landing it on TAP/Ethernet and not on
   LoRa, 802.15.4 and BLE leaves the gap exactly where a physically present
   attacker is most plausible. So it belongs at the router's frame
   ingress/egress or a shared link layer — not per-driver. Literal 802.1AE does
   not port regardless: MKA is 802.1X/EAP-based, while this tree already has
   Ed25519 identity and X25519 pairwise keys. What is buildable is
   MACsec-*shaped* framing over existing key material — SecTAG-equivalent
   framing, per-link group keys, rekeying, and a replay window per secure
   channel, across four heterogeneous link types. That is a project, not a
   change.
2. *A group key authenticates against outsiders, not insiders.* Every wayfinder
   link is multi-access — LoRa and BLE advertising are shared broadcast media —
   so a per-link connectivity association means a shared key, and any member
   holding it can forge frames as any other member. Eve holds no credential, so
   it stops Eve cold; a compromised node, or a revoked one before the purge
   propagates, could still spoof a peer. On that axis the pairwise
   challenge-response is *stronger*, being per-sender rather than per-group.

So the two are complementary, not redundant, and the ordering is: do the narrow
routing-layer fix now, because the gap is live, it reuses machinery that
already exists, and it needs no wire change. Keep it behind a tight boundary —
one module, one gate on next-hop promotion — so that if link-layer
authentication later makes `frame.src` trustworthy, removing this is a deletion
rather than an excavation.

### Implementation notes — four things the design did not predict

Recorded because each is a defect the design would have shipped with, and each
was found only by running the attack against the built fix.

**1. Gating route *selection* is not enough; there are two selection paths.**
`lookup_route` reads the cached `OriginatorRecord::best_next_hop`, but the
forwarding hot path uses `next_hop`, which recomputes from `paths` and never
consults the cache. Gating only the cache would have left forwarding open to
precisely the next hop the cache had refused. Both are gated; an engine test
asserts both, because the gap between them is invisible from either one alone.

`best_next_hop` also became `Option<Mac>`. It had been initialised to
`frame.src` at record insertion — before any gate could run — so a
first-contact attacker installed itself by construction. There is no honest
`Mac` for "no usable path yet".

**2. A proof must be renewed before it lapses, not after.** The first cut
challenged only neighbours whose proof was already gone, which meant every
proof cycle dropped the route for as long as the round trip took, and a
steady-state mesh flapped its next hop. `proof_needs_refresh` fires after one
expected interval against `proof_current`'s `MAX_MISSED_PROOFS`; the gap
between the two thresholds is the margin the exchange gets to complete in.

**3. The attacker can misdirect the challenge itself — and that was the sharp
one.** `get_egress_interface` resolves through the link-quality table, which is
written on frame *receipt*, before any authentication verdict. An attacker
spoofing a member's source address at a few frames a second makes its own link
look like the way to reach that member, and collects the challenge. It cannot
answer — but it does not need to. The proof never renews and the victim loses a
route it should have kept: the hijack degrades into a denial of service, which
is better but still a regression the fix itself introduced.

Two changes close it, and both are worth keeping in mind for anything else that
reasons about *where* a peer is:

- A challenge is emitted on **every** interface rather than the metric-chosen
  one. It is a couple of dozen bytes and rare, which is what makes the fan-out
  affordable, and it means the attacker no longer chooses where the challenge
  goes.
- Egress pins to the interface a challenge was actually **answered** on
  (`proven_interface`), in preference to the link-quality table. An answered
  challenge is attacker-proof by construction: only the key holder could have
  produced it. Without this the *data* still followed the poisoned egress even
  once the route was correct — the attacker collected the traffic without ever
  owning the route.

**4. The proof table looked starvable, and was not — the instrument was
wrong.** `attack_proof_starvation_by_neighbour_count` reported a gap: on a
20-neighbour mesh, twelve fully credentialed neighbours never became usable
next hops, which read as `MAX_IN_PROGRESS_PROOF` (then 16) evicting in-flight
challenges before their answers arrived. It was not. The scenario built its
density as a **star of 20 point-to-point links**, and in the simulator every
link an endpoint touches is one router interface — so the hub was configured
with 20 interfaces against a `MAX_INTERFACES` of 8. The router ignores an index
past that bound, silently, so spokes 8..19 had no OGM timer and no
participation gate. The starved set was exactly the interfaces that did not
exist, and the boundary sat at 8 whatever `MAX_IN_PROGRESS_PROOF` was set to.

Three things follow, and the second is the one worth carrying forward:

- **The scenario now uses one shared segment**, sized from
  `MAX_NEIGHBOR_KEYS` — the most neighbours a node can hold verified keys for,
  and so the most proofs it can ever legitimately owe at once. All 64 prove and
  route, and the verdict is `HELD`.
- **The table is not what makes it hold; the retry is.** `MAX_IN_PROGRESS_PROOF`
  stays at 16, a quarter of the key cache, so this density evicts. An evicted
  challenge is simply one that is never answered, and an unanswered challenge is
  already retried on `BatmanEngine`'s backoff — so eviction costs a round trip,
  not a route. The table bounds concurrent proof *throughput*, and the only
  requirement is that throughput exceed the rate at which proofs come due for
  renewal. Measured at full density: 4, 8, 16 and 64 slots all converge
  identically (every neighbour proven ~11 s in, no route lost over the following
  two minutes), while 1 slot never converges — it settles at 42 of 64 proven,
  the equilibrium where proof completions match expiries. The cliff is between 1
  and 4, so 16 carries at least fourfold margin.
- **Read the scenario's pass accordingly.** It fails only for a table small
  enough to fall under the renewal rate, which makes it a guard against gross
  mis-sizing, not a tight bound on the constant. Nothing currently pins the
  finer property it rests on — that a challenge lost to *eviction specifically*
  is retried and eventually proves. `an_unanswered_challenge_is_retried_on_an_
  exponential_backoff` (`libs/batman`) covers the retry and
  `the_in_progress_table_evicts_least_recently_issued_when_full`
  (`libs/wayfinder/src/auth.rs`) covers the eviction, but the two live in
  different crates and neither knows about the other.
- **Silent capacity truncation is the failure mode to design against.** Three
  of the four shells had already met this: the tokio driver `warn!`s on
  over-capacity wiring and the embedded driver made it a compile-time assert,
  its doc comment noting that the `debug_assert!` it replaced "compiled out of
  the `--release` images boards actually flash". `wayfinder-tick-driver` still
  carried that same `debug_assert!` — and the Python extension the simulator
  runs is a release build, so it compiled out there too. It now `warn!`s and
  holds its own interface count to the router's, and `Simulation` refuses a
  topology that gives any node more links than `wf.MAX_INTERFACES` outright,
  rather than measuring a mesh that is quietly not the one described.
- **A red-team verdict is a measurement, and measurements need controls.** The
  gap stood for as long as it did because the verdict was plausible. What
  settled it in minutes was running the same topology *unauthenticated* (all 20
  routed — so not a trust problem) and the same neighbour count on *one
  interface* (all 20 proved — so not a proof problem). Neither control existed
  in the suite.

**A bootstrap deadlock, avoided deliberately.** Proving a neighbour needs its
pairwise key, which needs its certificate, which under lazy cert distribution
may itself have to be fetched over the mesh. Gating that fetch on proof
deadlocks: nobody can prove anything because nobody can obtain the keys to
prove with. The cert-control plane therefore routes through
`next_hop_unproven_ok`, a deliberate hole. It is safe because of what travels
it — a certificate is public data and a `CertReq` carries the requester's own
signed cert — so an attacker attracting it learns nothing it could not read off
the air and can at worst blackhole cert distribution, which jamming already
achieves. **The data plane must never use it.**

**What shipped, by crate:** `MAX_MISSED_PROOFS`, the `proven`/`challenged`
tables, `challenge_candidates`, `note_proven`/`note_challenged`,
`proof_current`, `proven_interface` and the gate in `recompute_best`/`next_hop`
(`libs/batman`); `CHALLENGE_NONCE_LEN`, `MAX_IN_PROGRESS_PROOF`,
`issue_challenge`/`answer_challenge`/`verify_challenge_response` over
`frame_tag` and the pairwise-key cache (`libs/wayfinder/src/auth.rs`);
`poll_challenge` plus the two receive arms (`libs/wayfinder/src/lib.rs`);
`NextHopChallenge`/`NextHopResponse` and their headers (`libs/batman/src/wire.rs`);
`poll_due_challenges` (`libs/wayfinder-driver-core`), wired into all three
shells.

**The nonce needs no entropy.** `getrandom` is a `std`-only dependency of
`wayfinder-auth`, so there is none in `no_std`. The nonce is a PRF over a
monotonic counter keyed by this node's pairwise key *with itself* — a
Diffie-Hellman against its own public key, which only the holder of its secret
can compute. No RNG to plumb through every board.

*Corrected later (wf-qnp6):* that key is the same after every restart, and the
counter began again at 0, so nonces repeated and a recorded answer proved a
neighbour again. The key now mixes in entropy drawn at each boot
(`docs/design/51-challenge-nonce-session.md`), on every node that seeds it.
`attack_replayed_proof_after_restart` in `sim/scenarios/red_team.py` judges it.

**Domain separation is load-bearing.** A challenge response is a `frame_tag`
under the same pairwise key `tag_directed` uses, so the two could collide. The
response's `context` is `CHALLENGE_RESP_DOMAIN ‖ responder_mac` while
`tag_directed` passes a bare 6-byte MAC; a domain-then-MAC string can never
equal a bare MAC, whatever counter or payload an attacker picks. Relying on
counter values never colliding would have been fragile.

---

---

## 5. Gap 4 — certificate MAC is not bound to its key (high)

### What happens

`TrustAnchor::verify_cert` checks the version, the mesh id, the root signature
and the validity window. It does **not** check that `node_mac` is the address
`ed_pubkey` derives. A certificate binding a key to somebody else's address
therefore verifies perfectly.

This is worse than "a misissuing CA could hand out impersonation", because the
shipped CA *will*: `CertAuthority::submit_csr`
(`libs/wayfinder-server/src/authority.rs`, `submit_csr`) takes `node_mac` **from the
client**. Its only guard is that the MAC does not already hold a valid,
non-revoked certificate under a different key — which is first-come, not
proof-of-ownership. An attacker that passes the enrollment-token check can
claim any address not currently covered by a live cert, including one whose
cert has lapsed.

`wayfinderctl cert issue --mac` and `cert approve` have the same shape offline.
(`issue_user_cert`'s callers already derive the MAC — `authenticate_user` — so
user session certs are unaffected.)

Reproduced by
`test_a_certificate_naming_a_mac_its_key_does_not_derive_is_refused`
(`sim/tests/test_security.py`) and `red_team.py::attack_ca_misissuance`, both
now asserting the fix. Two red-team attacks were added alongside them for
surface this change created rather than closed —
`attack_compromised_root_takes_a_live_members_address` (what the binding is
worth when the attacker *is* the authority, and what it still does not buy) and
`attack_agreement_key_theft_via_address_binding` (what the deliberate narrowness
of binding `ed_pubkey` alone costs) — plus
`attack_squat_a_lapsed_members_address` for issue #39's closed window.

Both of the older fixtures had to be rebuilt before they measured anything: each
ran the victim node alongside the imposter, so the victim's address was in the
observer's neighbour cache legitimately and the assertion read the same either
way. The victim is now absent from the partition, which is both the honest
measurement and the case where impersonating it is worth doing.

### The fix — shipped 2026-09-05

**The key↔address binding is adopted, and the fixed-MAC re-key it forecloses is
accepted as the price.** That was the open question this section left standing;
it is now answered, and built. See "Accepted consequences" below for what
changed as a result, and "Implementation notes" for the four things the build
surfaced that this design did not predict.

Two layers:

1. **Verification side** — `verify_cert` rejects
   `derive_mac(&cert.ed_pubkey) != Mac(cert.node_mac)` with a new
   `AuthError::MacKeyMismatch`. This is the valuable half: it means even a
   *compromised CA* cannot mint an impersonation credential, because it would
   need a hash preimage. It turns the key↔address binding from a policy one
   node cannot audit into an invariant every node enforces for itself.
2. **Issuance side** — reject the mismatch in `submit_csr`, `cert issue`
   (validate an explicit `--mac` rather than silently honoring it) and
   `cert approve`, so the failure surfaces where the mistake is made rather
   than as "issued fine, rejected by every node".

Verify it *everywhere* a certificate's subject is chosen or trusted, not only
at the two ends: `verify_cert` is the invariant, the three issuance paths are
where the mistake is caught early, and §8.9's `cache_neighbor` identity lock
becomes defense in depth over the binding rather than the only thing holding
the address.

### Implementation notes — what the build surfaced

Four things, none of them predicted by the design above, and the first is the
one that would have shipped a broken product.

1. **Enrollment had to start renumbering the node, and the whole flow moved with
   it.** `wayfinder-tap` derived a node's MAC from its identity key *only* when
   an `auth:` block was configured; an un-enrolled node ran under a MAC
   generated once from a discarded throwaway key and persisted to
   `mac_state_path`. Enrollment then bound the certificate to *that* address —
   deliberately, so joining a mesh did not move a node, and the comment in
   `main.rs` argued for it at length.

   That is no longer expressible: an authority will certify only the address the
   presented key derives. So the identity seed is now resolved **once** at the
   top of startup and both the MAC and the management-TLS server identity are
   derived from it, which collapses two parallel three-way matches into one and
   makes "a node routes under the address its identity key derives" structural
   rather than conditional. The persisted-MAC fallback survives for the one node
   that has no identity key at all — no `auth:` block, no runtime identity, and
   no management server to have generated a seed for — which cannot be enrolled
   over the wire anyway.

   The consequence to state plainly: **an existing unauthenticated node
   renumbers on upgrade**, once. It is a one-time move for a node holding no
   certificate, against a permanent alternative — every online enrollment
   leaving the node signing OGMs under a certificate naming an address it does
   not answer to until someone restarts it.

2. **Three CSR builders were naming the wrong field.** `csr request`
   (`wayfinder-ctl`) and the web dashboard's `enroll::request` both built the
   request from `GetNodeInfo`'s `node_id` — the address the node *currently*
   answers to. Both now derive it from the `own_ed_pubkey` the node reports, and
   both say so out loud when the two differ, because a silent renumber
   discovered when peers stop answering is the worst way to learn about one.
   `auth enroll`'s `--mac` and `cert issue`'s `--mac` became *cross-checks*
   rather than overrides: an operator who passes the right one is confirming
   which seed they meant, and one who passes the wrong one is told which half is
   wrong.

3. **`submit_csr`'s live-cert lock stopped being load-bearing, and issue #39
   closed with it.** The lock was read off the *issued record*, whose window is
   strictly shorter than the revocation that makes it matter — so between a
   record expiring and its revocation expiring, a stranger could be issued a
   certificate for a departed member's address and have it honoured mesh-wide.
   The binding closes that more completely than #39's own planned fix
   (consulting persisted revocations): the address is not another key's to claim
   at *any* time, so there is no window to be inside. The test that pinned the
   window open said in its own assertion message what to do when it started
   failing, and that is what was done — folded into
   `a_different_key_cannot_reclaim_a_revoked_mac`.

4. **§8.9's identity lock became unreachable through a certificate, and its
   tests had to be rebuilt on what it can still reach.** `cache_neighbor`
   refuses to replace a live member's `ed_pubkey`; with the binding, two
   different keys cannot both derive one address, so `verify_cert` refuses the
   second certificate long before the cache sees it. The rule is kept — §8.9
   already called it defense in depth — but what it now guards is a `derive_mac`
   collision: 46 bits, negligible by accident and days of GPU time on purpose.
   Its seven tests could no longer *mint* the state they were testing, so they
   now build it directly (a genuine verified certificate with its subject
   rewritten, which is what a collision would produce) and drive
   `cache_neighbor` rather than `verify_ogm`. A new test pins the outer refusal
   that displaced them.

Two notes on the test churn, for anyone repeating this shape of change. It came
to **~130 tests**, not the 67 this section estimated — the codebase grew. But
the prescription held exactly: in `libs/wayfinder/src/auth.rs`, 223 of 225
fixture sites already paired seed *n* with `mac(n)`, so redefining that single
helper to `Keypair::from_seed(&[n; 32]).derived_mac()` fixed 328 of the crate's 347 tests in
one edit. The residue was worth reading rather than mechanising — every one of
those sites was a fixture asserting something the binding has since made
impossible.

`wayfinder-test` was the exception this section predicted, and it was *smaller*
than feared: machine identities now come from `machine_keypair(index)` rather
than a topology counter, and only the five auth-using suites cared. The 63
routing tests were indifferent to the MAC values changing under them.

### Accepted consequences

- **Key rotation at a fixed MAC becomes impossible — accepted.** If the address
  is derived from the key, re-keying necessarily changes the address; a re-keyed
  node is a new originator, and callers that assumed an address survives a
  re-key must be changed to expect a new one. This is the trade the decision
  above makes deliberately: an address that cannot outlive its key is what makes
  the binding an invariant a node can check for itself, and a mesh that needs a
  node back under its old address re-keys to the old key or renumbers.
  Certificate *renewal* (same key, new window) still works, and still changes
  the fingerprint, so the existing `CertFp` → `NeedCert` refetch path is still
  needed and still exercised. Two existing tests assert rotation at a fixed MAC
  and must be converted to renewal.
- **`submit_csr`'s live-cert lock stops being the load-bearing guard.** It was
  first-come proof-of-nothing; once the MAC is derived, a different key claiming
  a live member's address is refused because the address is not that key's to
  claim. Keep the lock — it is still what refuses a second *live* certificate
  for one key — but it is no longer the thing preventing impersonation, and the
  comment at `authority.rs` that says so should be corrected rather than left to
  mislead the next reader.
- **Test churn is wide but mechanical.** Enforcing this broke 67 tests across
  `wayfinder-server`, `wayfinder-test` and `wayfinder-ctl` — every fixture that
  mints a cert for an invented MAC. The fix is for test helpers to derive MACs
  rather than invent them; where a module's `mac(n)` helper is paired
  consistently with seed `n`, redefining that one helper fixes the whole
  module at once. `wayfinder-test` is the awkward one: node identity there comes
  from the switch *topology*, so making it derive touches all 63 routing tests,
  not only the auth ones, and MAC ordering changes (worth watching for
  tie-break-sensitive assertions).

---

## 6. Gap 3 — certificate expiry does not evict a cached neighbor (medium)

### What happens

Verifying an OGM caches the peer's `VerifiedCert` *and* the pairwise key
derived from it. `cache_neighbor` only ever overwrites an entry; nothing prunes
one whose certificate has expired. `tag_directed` and `verify_directed` look
the pairwise key up by MAC without consulting `not_after`.

So when a member's enrollment lapses: its OGMs stop verifying and its route
correctly ages out, but **the link-local data plane between it and any neighbor
that already admitted it keeps working**, indefinitely. Certificate expiry is
documented as the mesh's *passive* revocation mechanism — "what bounds the
damage from a leaked key with no network" — and it does not, for an adjacent
peer. Only an active revocation does.

Reproduced by `test_expiry_does_not_cut_off_an_already_cached_neighbor`
(`sim/tests/test_security.py`).

### Fix

A `live_neighbor(mac)` accessor that treats an expired certificate as absent,
with every neighbor lookup (`neighbor_x_pubkey`, `neighbor_cert`,
`tag_directed`, `verify_directed`) routed through it, plus an
`evict_expired_neighbors()` sweep in `set_time` so the bounded table cannot
fill with lapsed members and start evicting live ones. Both guard on
`now_unix == 0` ("clock never set"), matching `prune_expired`'s existing
behavior — otherwise an unset clock evicts everything.

One behavior change falls out: an expired cached cert previously produced
`OgmVerdict::Rejected` on the fingerprint path; with the entry evicted, the
fingerprint no longer resolves and the verdict is `NeedCert`. Both drop the
OGM, which is the security property. `NeedCert` additionally attempts a fetch,
which is what recovers the link if the peer has since renewed.

No wire change, no new dependency, no clock requirement beyond what cert
validity already needs.

---

## 7. Observability (applies to gaps 1 and 2)

Per the root `CLAUDE.md`'s "metrics are first-class": the blackhole in gaps 1
and 2 is currently **silent**. `tag_directed_into`
(`libs/wayfinder-driver-core/src/lib.rs:215`) drops an untaggable directed
frame with a bare `warn!` and no counter, so a poisoned route is
indistinguishable from a healthy one to an operator, and to an application
sitting on top of the mesh.

Two things to fix together, in one small MR that does not depend on any of the
above:

1. **A bounded counter or rate on `CentralRouter`** for directed frames dropped
   for want of a pairwise key with the next hop, surfaced over the management
   API and on the TUI Metrics tab (use the `add-metric` skill). Prefer a
   `RateEstimator` over a monotonic total, per the same rule.
2. **Demote the `warn!` to `trace!`.** It is reachable by arbitrary remote
   input on a hot path, which `CLAUDE.md`'s logging rules forbid at `warn!` —
   an attacker can drive it as a log flood today.

State lives in `CentralRouter`, not the driver, so an embedded node has it too.

---

## 8. Sequencing

Revised by §4. The original order (2 → 1) assumed two bugs sharing a freshness
field; they are one bug with one fix, and it is no longer blocked on the
wall-clock question.

1. ~~**Gap 3**~~ — done.
2. ~~**Observability (§7)**~~ — done: `untaggable_drop_rate` on
   `CentralRouter`, surfaced through `NodeMetrics` to `wayfinderctl`, the TUI
   and the web UI, and the remote-drivable `warn!` demoted to `trace!`.
3. ~~**Gaps 1 + 2, via §4's next-hop challenge**~~ — done. One change closed
   both. No wire-format change to the OGM, no per-hop signature, and it did not
   need §2's wall clock, because the freshness is a receiver-chosen nonce
   rather than a shared clock.
4. ~~**Gap 4**~~ — done (2026-09-05). The widest test churn of any change in
   this document (~130 tests), and it moved the enrollment flow with it: see
   §5's "Implementation notes". §8.10 and §8.11 do not depend on it and are what
   is left.
5. **§2's time bucket** — still worth landing on its own merits (it bounds
   replay of a *stale* OGM at a fresh receiver, which the challenge does not
   address), but it is no longer on the critical path and it still owns the
   embedded wall-clock question. Sequence it after the above, or drop it if the
   clock question stays unsettled.
6. **Per-link (MACsec-shaped) authentication** — the eventual general answer,
   and the only one that also covers unauthenticated flooded `Bcast`. A
   project, not a change; see §4's closing subsection for what it does and does
   not subsume.

   One consequence of that `Bcast` exemption was closed separately, because it
   did not need authentication to fix and was far worse than the injection
   nuisance this document had conceded (issue #31). A `Bcast`'s `orig` and
   `seqno` are read from inside the payload, so the receiver's dedup table is
   state an outsider writes to directly — and it neither evicted nor bounded a
   seqno jump. One frame naming a member with `seqno = u32::MAX` silenced that
   member's broadcasts *permanently* and mesh-wide; about `MAX_ORIGINATORS`
   ghost origs did the same to every originator not already in the table. ARP
   rides broadcast, so this was address-resolution denial, not just payload
   loss.

   The fix is worth stating as a property rather than as a list of checks,
   because the first attempt at it was a list of checks and was still
   exploitable. **No check on the frame can help**: a keyless attacker passes
   every check available, since every field it is judged on is one the attacker
   wrote. What the receiver can do instead is refuse to hold a wrong high-water
   for long — `BroadcastSeqnoEntry::admit` treats a run of sequence numbers
   that do not advance the high-water as evidence against the *high-water*
   rather than against the frames, and resynchronises after
   `BROADCAST_SEQNO_RESET_PROTECTION`. Whatever put a wrong value there — a
   forgery, a re-seed after eviction, or the originator rebooting, which the
   code cannot tell apart and does not have to — the originator's own traffic
   corrects it within that bound.

   Two details in that are load-bearing, and both are places the first attempt
   went wrong:

   - The band treated as an ordinary duplicate must be **narrow**. A forgery
     needs no implausible leap; one *inside* the acceptance window is taken as
     a genuine advance, and the victim's own broadcasts then sit behind it. A
     wide "behind" band swallows exactly those, and the victim stays silent
     until its counter climbs past the forged value — measured at 98.5%
     suppression from 0.1 packets per second of injection.
   - The resync must restore **the sequence number that opened the run**, not
     whichever frame trips the deadline. Otherwise a third party waits out a
     run an honest, rebooting originator earned and substitutes its own number,
     reconstructing the original attack from two frames thirty seconds apart.

   What this does *not* do is make a `Bcast` authentic, which is still this
   item's job. The residual it leaves is a sustained one: an attacker injecting
   continuously, faster than the victim broadcasts, keeps advancing the
   high-water and so keeps clearing the correction. That is a flood, which an
   outsider can mount against this protocol regardless; the change is that it
   can no longer be a one-shot with permanent effect.

   Note what is **not** the fix, since it has now been proposed twice: dropping
   data-plane frames whose `frame.src` has no originator entry. §3's "What does
   *not* fix it" already rejected the equivalent `live_neighbor(src)` lookup
   because a member MAC is copied off the air; it is dead code for
   `Unicast`/`Mcast` (which `strip_directed` pairwise-authenticates); and it
   does not touch `orig`, which is the field the damage is keyed on.

## 8.7 The pairwise trailer was required by link dst, not by sub-type — **fixed**

Found by the 2026-08 directed-data-plane sweep, not by the original four-gap
analysis. Shipped fixed; recorded here because the wrong design is the one a
reader is most likely to re-derive as an optimization.

### What happened

`strip_directed` decided whether a frame had to carry a pairwise trailer from
`frame.dst.is_multicast()` — the **link-layer** destination. The exemption was
meant for floods (a pairwise key cannot cover a one-to-many send), and on
honest traffic it was accidentally correct: a `Unicast` always *did* wear a
unicast link dst.

But the link dst and the inner `dest` are unrelated fields, and both are
attacker-chosen on an injected frame. `handle_unicast`/`handle_mcast` decide
local delivery and forwarding from the **inner** `dest`. So an outsider holding
no credential could set the link dst to a group MAC (skipping the tag check)
and the inner dest to a member (winning delivery) — an unauthenticated
injection primitive into the directed data plane, exactly what the tag exists
to prevent.

The relay case is worse than the delivery case. `plan_dispatch` re-tags every
directed frame it forwards, so a relay that accepted the injection stamped its
own *genuine* pairwise tag onto content it had never authenticated. A node two
hops from the attacker, sharing no medium with it, then accepted those bytes as
authenticated member traffic. The forgery was laundered into legitimacy by an
honest node.

### The fix

Decide the requirement from the BATMAN sub-type alone
(`wayfinder_driver_core::requires_pairwise_tag`, since renamed to
`required_proof` and widened by design 17 to return a `RequiredProof` rather
than a bool — the reasoning below is unchanged), and apply the same predicate
on ingress (`strip_directed`) and egress (`tag_directed_into`) so the two halves
cannot drift. Exempt exactly the packets for which a pairwise tag is impossible
or redundant — `Ogm`, `Bcast`, `Keepalive` (one-to-many) and `CertReq`,
`CertReply` (self-authenticating, and requiring a tag would stop lazy cert
distribution bootstrapping the very keys the tag needs). Everything else
requires one, **including an unrecognised sub-type**: the engine falls back to
`route_by_dest`, so it is directed in every way that matters. The match is
exhaustive over `BatmanPacketType`, so a new variant cannot be added without
classifying it.

Note the deliberate asymmetry: ingress stays *dst-blind* **among the addresses
that could mean us** (§8.12 later narrowed it to exactly that; as first written
this sentence had no qualifier). A genuinely tagged frame is accepted under a
group link dst, because `verify_directed` binds the tag to `(pairwise key,
counter, src, frame)` and the key is per-(sender, receiver) — only the intended
peer can verify it, so shouting buys the sender nothing. Re-adding a dst check
on ingress that could *admit* a frame would reintroduce a decision keyed on the
attacker's own field.

What §8.12 added is the other half: a group dst still reaches the verifier,
unchanged, while a unicast dst naming a *third* node is dropped before it — and
only for the two pairwise-keyed proofs, where the verifier would have refused it
anyway. That drop can only ever refuse a frame, never admit one, which is what
keeps it on the right side of the rule above. Its reasoning is there, not here.
All three tests below still hold under it.

### Reproduced by

`red_team.py::attack_multicast_addressed_directed_delivery` (delivery) and
`::attack_injected_directed_laundered_by_relay` (relay laundering), both now
`HELD`. Unit coverage in `libs/wayfinder-driver-core`:
`strip_directed_drops_a_group_addressed_unicast_without_a_tag`,
`a_group_addressed_unicast_is_never_laundered_by_a_relay` (with a live
tagged-frame control, so an empty sink means *refused* rather than
*unroutable*), and `a_tagged_unicast_is_accepted_even_under_a_group_link_dst`
pinning the asymmetry above.

### Residual

`BatmanPacketType::from_u8` ends in a `_ => None` wildcard over `u8`, so adding
an enum variant forces a classification in `required_proof` (a compile error)
but **not** its byte mapping in `from_u8`. A variant added to the enum and
forgotten in `from_u8` decodes as `None`, fails closed, and is dropped on every
node — visible only as `untaggable_drop_rate`. Deriving both from one macro list
would close it; out of scope for the fix itself. Still open as of 2026-09-05:
`from_u8` is eleven hand-written arms ending in `_ => None`.

---

## 8.8 A certificate could bind a member at a reserved address — **fixed**

Found by the 2026-08 certificate-issuance sweep as one of two *measured*
consequences of gap 4 (§5). Unlike gap 4 itself, this one is not blocked on the
key↔address binding: it is a property of the address alone, so it shipped ahead
of §5 and holds whichever path §5 eventually takes.

### What happened

`verify_cert` never inspected the subject MAC's bits. Since `submit_csr` takes
`node_mac` from the client (§5), a misissuance could bind a key to
`ff:ff:ff:ff:ff:ff`, to `00:00:00:00:00:00`, or to any multicast (group-bit)
address — and the certificate verified perfectly. A victim then cached a
pairwise key against that address and listed it as an admitted member.

Admission was the whole of it: a route additionally needs a next-hop proof a
bare injector cannot answer (§4). But admission is not nothing, because the
pairwise key is what `verify_directed` consults — so a directed frame
purporting to originate from "every node", or from the null address, would have
passed. It is also an address-type confusion the routing and flooding logic was
never written to expect as an *originator*.

### The fix

`verify_cert` rejects a reserved `node_mac` with `AuthError::ReservedAddress`:
the group bit set on the first octet (which subsumes broadcast), or all-zeros.
The check sits deliberately *after* the signature check — it rejects a cert the
mesh root genuinely signed, so it is a misissuance rather than a forgery, and
the error says so.

It is deliberately narrower than the convention `derive_mac` stamps
(`force_locally_administered_unicast`): it does **not** require the
locally-administered bit, because a node may legitimately route under a
globally-administered address its hardware came with. Only addresses that mean
"not one node" are refused.

Nothing is checked on the issuance side. A CA that signs such a cert now mints
one no node will honour, which is the fail-closed direction; surfacing it at
`submit_csr` as well is a small follow-up, not a correctness requirement.

### Reproduced by

`red_team.py::attack_reserved_address_originator`, now `HELD`. Unit coverage in
`libs/wayfinder-auth/src/cert.rs`: `reserved_node_mac_rejected` over all four
shapes, and `ordinary_unicast_node_mac_still_verifies` pinning the narrowness
above (a derived MAC, a compact test MAC, and a globally-administered one).

### Fallout worth recording

`wayfinder-test`'s harness numbered machine identities from zero, so
`machine1` held `00:00:00:00:00:00` — the null address — and every authed
fixture was quietly certifying a node at it. Identities are now one-based. The
symptom was the useful part: the fixture did not error, it simply failed to
converge, which is the same shape as the benchmark hazard recorded in the root
`CLAUDE.md`.

---

## 8.9 A second certificate could displace a live member's cached key — **fixed**

The other of the two *measured* consequences of gap 4 (§5) found by the 2026-08
sweep, and like §8.8 it is not blocked on the key↔address binding — so it too
shipped ahead of §5 and holds whichever path §5 eventually takes. Unlike §8.8
it is an **availability** attack, which §4's next-hop proof does not touch.

### What happened

`cache_neighbor` found a neighbour entry by `cert.mac` and overwrote it
unconditionally. A second CA-signed certificate for a live member's MAC, under
an attacker's key, therefore replaced the victim's cached entry on the next
accepted OGM — and with it the pairwise key derived from that certificate.

The pairwise key is symmetric ECDH, so the damage runs **both ways at once**:
once the victim's cache holds the attacker's key, a directed frame the real
member tagged fails `verify_directed`, and so does one the victim tags back.
Measured at **0/6 delivery** against a delivered baseline — a total, sustained
denial of one named member's authenticated data plane from a single misissued
certificate. Nothing here lets the attacker *read* that traffic; it needs to
win the route and answer a proof for that. It only has to make the address
contested.

This supersedes §6's remark that "`cache_neighbor` only ever overwrites an
entry", which was true when that section was written.

### The fix

`cache_neighbor` refuses to replace a **live** member's `ed_pubkey` with a
different one; a same-key renewal still caches. That makes a receiver no more
permissive than its own authority, which enforces exactly this at issuance
(`libs/wayfinder-server/src/authority.rs`): same identity key + new window is
re-issued, a different key while the held certificate is inside its window is
rejected, and revocation deliberately does not lift the lock.

No new flow was needed — three mechanisms that already existed compose into
one:

- ingesting a revocation calls `evict_neighbor`, so a revoked member leaves no
  entry for the rule to collide with;
- a lapsed certificate is dropped by `evict_expired_neighbors` and read as
  absent by `live_neighbor` (§6's fix), so the address frees itself once the
  window is out;
- re-admission is already modelled by `RevocationRecord::cancels`.

Two edges are decided rather than inherited:

- **An unset clock admits the new key.** `live_neighbor` calls everything live
  when `now_unix == 0`, so mirroring it would make an unclocked node — an
  embedded one has no wall clock today — refuse a legitimate re-key forever.
  Such a node cannot judge certificate validity at all, and the authority
  itself fails closed on a zero clock rather than locking addresses on one.

  This leaves the rule inert on a board, which is latent rather than
  exploitable: no board constructs an `OgmAuth` at all today, and at
  `now_unix == 0` `verify_cert` would refuse every certificate a real authority
  issues anyway. It is a blocker to *enabling* embedded auth, not a hole in a
  shipped one — tracked by the "Auth on Embedded" epic.
- **The comparison is on `ed_pubkey` alone**, matching the authority's lock. An
  agreement-key-only rotation is something the CA will sign for a live member,
  so a wider rule would reject a certificate this mesh's own authority had just
  issued.

The OGM's verdict is deliberately untouched. The certificate really is
CA-signed and its signature really does check out, so this stays a decision
about what the node *caches*; binding the address to the key at verification
time is §5's job.

### Observability

Paired with a new `AlarmKind::IdentityConflict`, raised against the contested
address. Nothing is broken by the time the refusal fires, which is precisely
why it has to be reported: a silently dropped loser presents to an operator as
unexplained route flapping, with the real cause — an authority that issued
twice for one address, or an anchor no longer under sole control — nowhere in
view. `derive_mac` yields 46 bits, so an accidental collision is negligible
(7.1e-9 at 1,000 nodes) and a deliberate one is days of GPU time; this is a
credential-issuance condition far more often than an address-space one.

### Reproduced by

`red_team.py::attack_misissued_cert_overwrites_live_member`, now `HELD` (key
never flips; 6/6 delivery under a 40 Hz flood of the second certificate). Unit
coverage in `libs/wayfinder/src/auth.rs`, covering both the refusal and the
four edges it must not swallow.

### What §5 changed here

Nothing is still open. §5 shipped on 2026-09-05, and this rule became defense in
depth over it rather than the thing holding the address: the binding removed the
precondition, so a second *certified* key for one address can no longer exist.
What the rule now guards is a `derive_mac` collision, which at 46 bits still
earns its few lines.

Two things moved with it, both recorded in §5's implementation notes. The
`IdentityConflict` alarm is raised from `verify_ogm`'s refusal now rather than
from `cache_neighbor`'s, because that is where the condition is caught — leaving
it where it was would have made the mesh's most serious credential fault silent
while the same attacker's directed frames raised `UnauthenticatedTraffic`
against the *victim*. And the rule's tests build their colliding entry by hand,
because it can no longer be minted.

The "unset clock admits the new key" edge survives, and is now the only place
where an unclocked node is *more* capable than before: it still cannot judge
validity, but it *can* check the binding, which is the first thing in this area
that works without a wall clock.

---

## 8.10 A proof outlives the key it needs — **fixed**

Found by the 2026-08 next-hop-proof sweep. Not a consequence of gap 4, and not
closed by anything above: it is an interaction *between* §6's fix and §4's, each
of which is correct alone.

### What happens

§6's `evict_expired_neighbors` drops a lapsed member's pairwise key from
`OgmAuth` at `set_time`. §4's next-hop `proven` table lives in the routing
engine and is **not** swept when that happens, so `proof_current(mac)` keeps
reading true for up to `MAX_MISSED_PROOFS` intervals afterwards.

The two halves then disagree. Path selection gates on `proof_current`, so the
engine goes on choosing the lapsed neighbor as a next hop; the data plane
resolves its key through `live_neighbor`, gets `None`, and drops the frame at
dispatch. **The route reports healthy and every directed frame over it
vanishes.** Renewal cannot rescue it from inside the window either —
`issue_challenge` fails closed for a neighbor with no key, so the proof cannot
be refreshed, only allowed to lapse.

Measured directly: after the peer's certificate expires there is a run of
sampled instants where the victim reports a route to it *and* reads its proof as
current *and* has already evicted its key; a real payload queued in that window
was dropped at dispatch while `has_route` stayed true.

### Why it is bounded, and why it still matters

It is transient (the route purges once the proof itself lapses), confined to one
neighbor, and the drop is metered — §7's `untaggable_drop_rate` is exactly the
counter that fires. What is not acceptable is that the route table *lies* for
the width of the window: an application on top of the mesh is told it has a
usable path, which is the thing §7 was added because operators could not
otherwise see.

### The fix — shipped 2026-09-05

Key eviction and proof invalidation are now one event, driven from the only
place that can see both: `CentralRouter::set_auth_time`, which advances the
certificate-validity clock and then reconciles the engine's `proven` table
against what key material survived. Both driver shells that set that clock go
through it; reaching past it to `auth_mut().set_time(..)` advances one half and
not the other, which is precisely how the defect arose, and the method's doc
says so.

**Written as a reconciliation, not as an eviction handler.** The first cut of
this design proposed passing the MACs `evict_expired_neighbors` dropped, on the
grounds that it already knows exactly which ones it dropped. Sweeping instead on the *predicate* —
`BatmanEngine::retain_proven(now, |mac| auth.has_live_key(mac))` — is both
simpler and strictly stronger, because expiry turns out not to be the only way
a key can go. A neighbour evicted from a full key cache loses its pairwise key
with no expiry involved and produces the identical blackhole; an event-shaped
fix would have closed the measured path and left that one open.
`a_key_evicted_by_cache_pressure_takes_its_proof_too` pins that case, and fails
if only expiry drives the sweep. It also needs no bounded buffer of pending
evictions (which could overflow and lose one), and it is idempotent.

Its cost is not free, though, and the first draft understated it: the outer pass
is over `proven` (bounded by `MAX_ORIGINATORS`), but each entry costs a scan of
`neighbors` (`MAX_NEIGHBOR_KEYS`), and on the tokio shell this runs per *frame*
rather than per timer tick. So the sweep is gated on `OgmAuth::key_generation`,
a counter bumped wherever a cached key stops being reachable — expiry,
revocation, or the full-table overwrite. Steady state is one integer comparison;
the scan happens only when something actually went. Note which paths bump it:
gating on "did `set_time` evict anything" instead would have reopened the
capacity-eviction hole this design exists to cover, since that eviction never
runs through the clock at all.

One limit on "strictly stronger", since it is easy to over-read: the
reconciliation covers every way a key can go, but its only *trigger* is
`set_auth_time`. A shell that never advances the auth clock never sweeps.
`wayfinder-embedded-driver` is such a shell today — it wires no auth clock at
all — so a board that enabled auth through `Driver::router_mut` would still hold
the stale proof. No board wires mesh auth yet, so this does not bite; wiring the
clock is what closes it, and is the same call the two host shells make.

Two smaller decisions, both places the obvious move is wrong:

- **The path survives; only the proof goes.** Unlike `revoke_originators`, this
  does not delete the originator record. A lapsed member is not a shunned one —
  it may renew — and keeping the path means renewal is one challenge away rather
  than a rediscovery. What it must not keep is the *cached* `best_next_hop`, so
  the sweep recomputes selection in the same call: that cache is what the
  management API and the forwarding fast path read, and leaving it to the next
  OGM or periodic sweep is the whole of the defect.
- **`challenged` is deliberately left alone.** `revoke_originators` clears it,
  but it can afford to — it deletes the record, so the MAC stops being a
  challenge candidate at all. Here the neighbour stays a candidate, and
  `challenged` is the retry *backoff*; a keyless neighbour is exactly one whose
  challenges keep failing closed, so clearing it would un-throttle the retries
  rather than tidy anything up. It clears itself the moment the neighbour proves
  itself again.

**The reverse direction needs nothing.** A proof lapsing while the key is still
live does not blackhole: selection simply stops
choosing the hop, the data plane never gets a frame to drop, and the next
challenge renews it.

### Reproduced by

`red_team.py::attack_proof_survives_key_eviction_window`, which flips `GAP` →
`HELD` (the route to the lapsed peer now clears within a second of its
certificate expiring, and no sampled instant shows a current proof over an
evicted key), with its `BASELINE` entry in `sim/tests/test_red_team.py`.

Unit coverage holds both halves, as the interaction demands:
`an_expired_neighbours_key_takes_its_next_hop_proof_with_it`
(`libs/wayfinder/src/lib.rs`) drives a real certificate to expiry through
`set_auth_time` and asserts the key, the proof and the cached next hop all go
together. Three engine-level tests (`libs/batman/src/engine.rs`) pin the sweep
itself: that it recomputes selection in the same call, that it falls back to a
path whose key is still live rather than dropping the destination, and that it
leaves the challenge backoff standing.

---

## 8.11 A replayed OGM pins an originator's seqno high-water — **fixed**

Found by the 2026-08 OGM-semantics sweep. The OGM-path twin of §8.6's `Bcast`
high-water blackhole, which was fixed first; this path now shares its
machinery.

### What happens

The attacker captures a **genuine, correctly signed** OGM from a member at a
high sequence number and replays it under its *own* link-layer source. Two
things follow, and only the first is intended:

- The forged path "hq via eve" never becomes a usable route. Eve holds no
  credential and cannot answer a next-hop challenge, so §4's fix holds exactly
  as designed.
- The victim's `OriginatorRecord` for **hq** — keyed on the originator inside the OGM,
  not on the forwarder — takes the replayed sequence number as its high-water
  anyway. Every genuine OGM hq subsequently emits sits *below* it and is
  discarded as stale, so the victim never acquires a route to a genuinely
  adjacent hq at all. A control run without the attacker acquires one.

Refreshing the replay (measured at 5 Hz) keeps `last_heard` live so the record
never ages out, holding the pin for as long as the attacker keeps transmitting.

Note what this is *not*: nothing here is forged, so nothing on the verification
path is wrong. The OGM really is hq's and really does verify against hq's key.
§4 deliberately separated "this OGM originated with hq" (which is true) from
"hq is reachable via this sender" (which the proof refuses), and the seqno
bookkeeping runs on the first claim — correctly, since that is the claim the
originator actually signed. The attack spends a true statement, replayed.

### Why refusing the frame outright was not the fix

The first instinct here is to admit nothing at all from a neighbour that has not
proven itself. It does not survive contact with §4's own measurement.

`verify_ogm` (`libs/wayfinder/src/auth.rs`) takes the payload and nothing else;
the signature covers `orig ‖ seqno ‖ cert`. **`frame.src` is not an input to any
check**, which is exactly what §4 established, and the attack it measured is
Eve replaying *under hq's spoofed link-layer source*. In §8.11's scenario hq is
genuinely adjacent and proven — the control run acquires a route through it —
so `proof_current(frame.src)` reads true for a replay carrying `src = hq`. The
gate costs one challenge round-trip at cold start and the attacker's answer is a
one-line change to the injection.

The reason recorded above ("a legitimate neighbour is unproven during ordinary
acquisition") is the weaker of the two objections and was not quite right:
recording a path and advancing a high-water are separable, so the bootstrap
deadlock is avoidable. The spoofing bypass is the one that rules the gate out,
and it is §8.6's lesson again — no check on a frame field helps when the
attacker writes that field.

What the instinct *is* right about is the shape of the defect: a value any
frame can write was deciding whether a **proven** neighbour's path got learned
at all. The fix follows from taking that seriously — narrow what the value
governs, rather than trying to trust who wrote it.

### The fix — shipped 2026-09-05

Two changes. The first closes the measured attack; the second bounds what it
could still do to nodes behind the victim.

**1. The high-water governs re-flooding and content freshness — not path
learning.** `handle_ogm` used two comparisons against one field —
`incoming_seqno > record.last_seqno` for re-flooding and `>=` for everything
else — to answer three unrelated questions: may this OGM be re-flooded, may this
node learn the path it arrived on, and may its advertised multicast memberships
be believed. Only the first two are the high-water's business. Loop protection needs a per-originator high-water;
*path learning* needs nothing of the sort, because a path's own freshness
already lives in `NeighborStats::last_seqno`, and its liveness is the next-hop
challenge's job — which §4 settled, and which the seqno never could do
("possession of a public authenticator over static content proves nothing about
the possessor"). Membership stays gated on freshness, because that is content
the originator asserts rather than an observation this node made: a replayed old
OGM must not be able to revert a live member's groups.

So a jammed high-water now costs re-flooding, plus the memberships that
originator's OGMs assert — content it claims, rather than anything this node
observed. The victim learns the path, challenges the neighbour, and routes.

**2. An `admit`-shaped resync, shared with the broadcast table.** The
three-arm decision §8's sequencing item 6 arrived at is now one implementation
— `SeqnoBands` + `admit_seqno` in `libs/batman/src/lib.rs` — parameterised by
band widths, with `BroadcastSeqnoEntry::admit` delegating to it and
`OriginatorRecord` carrying its own `resync_watch`. Both of that item's
load-bearing details carry over untouched: the run must *persist* before it is
believed, and the high-water resynchronises to the number that **opened** the
run rather than to whichever frame trips the deadline. Writing it twice was the
obvious way for the two copies to drift, and the second copy is the one nobody
would have re-derived the reasoning for.

**Why this half is load-bearing, and why the obvious argument for it is wrong.**
The tempting justification — "it bounds how long an attacker can suppress
re-flooding" — is weak on its own, and the red-team scenario does not support
it: that run is 25 s against a 30 s reset protection, so the correction never
comes due and `HELD` there measures the decoupling alone. (Nor can a fast
attacker hold the correction off; her refreshes carry the number she already
pinned, so they read as duplicates and never touch the watch, whose `since` is
deliberately not refreshed by a continuing run.)

The real argument is a **regression the decoupling would otherwise introduce**,
with no attacker in it at all. Before it, an originator that restarted its
counter — a reboot, or a `u32` wrap — had its OGMs refused outright, so
`NeighborStats::last_heard` was never refreshed, its paths aged out, and
`purge_stale` dropped the record; the next OGM then re-seeded a correct
high-water. **Eviction was the self-healing path.** Decoupling deliberately
refreshes those paths, which removes it: without the resync a restarted
originator's high-water would stand forever, and every relay in the mesh would
stop forwarding that member's OGMs permanently while the route to it looked
healthy one hop away. The two halves are not independent — the first needs the
second to stay safe.

Pinned by `a_restarted_originator_is_reflooded_again_within_the_reset_protection`,
which asserts the record survives `purge_stale` precisely to show the old
recovery is gone.

### Implementation notes — what the build surfaced

**1. The broadcast reorder tolerance could not be inherited.** At
`BROADCAST_SEQNO_REORDER_TOLERANCE = 64`, a rebooted hq re-emitting from 1
against a high-water pinned at 56 sits *inside* the band — every one of its OGMs
would read as an ordinary duplicate, no run would ever be watched, and the
correction would never fire. The band is the line between disbelieving the
*frame* and disbelieving the *high-water*, so it has to be sized to the space it
judges: OGM reordering is bounded by hop-by-hop re-flooding under a draining
TTL, which spreads a flood's copies across a few sequence numbers rather than
tens. `OGM_SEQNO_REORDER_TOLERANCE` is 16.

Narrowing the band made this rarer rather than impossible: a restart against a
high-water of 16 or less sat inside it from the first OGM, and every restart met
past the first hop climbed into it, because the hop before had held the first
numbers back. A number behind the high-water is therefore evidence too, and a
newer one completes the run once it has persisted (`wf-r3sn`).

**2. A first sighting has to seed the high-water, not be judged against zero.**
With `OGM_SEQNO_WINDOW` narrower than the broadcast one (256), any originator
already past that when first heard would read as out of band *on contact* — no
re-flood for a reset-protection interval, on every cold join to a running mesh.
`BroadcastSeqnoEntry::seeded` had already met this and answered it; the OGM path
now seeds identically, and is safe for the same reason rather than in spite of
it — a wrong seed is corrected by the originator's own next OGMs.

**3. The narrow window is the first line, not a redundant one.** It is tempting
to widen it on the grounds that the resync corrects a wrong high-water anyway.
It should not be: a far-ahead replay landing *outside* the window is refused
outright and never pins anything, where one inside the window is accepted and
costs a reset-protection interval to undo. The resync is the fallback for the
case the window cannot see — a replay close enough to be plausible, or a
first sighting that had nothing to judge against.

**4. The record's eviction stamp had to keep the rule its broadcast twin
states.** `BroadcastSeqnoEntry::last_updated` is documented as deliberately not
refreshed by a non-advancing frame, "so an attacker's stream of non-advancing
frames must not be able to pin a poisoned entry at the top of the eviction
order". The first cut of the decoupling refreshed `OriginatorRecord::last_heard`
on every frame it learned from, quietly dropping that rule for the originator
table. It is restored — and it is the *useful* direction as well as the safe
one, because a jammed record that sorts old and gets evicted has its high-water
reseeded, which cures the jam outright. Path liveness is unaffected: routing
reads `NeighborStats::last_heard`, which is refreshed regardless.

**5. Two integration tests were injecting sequence numbers no live originator
could have emitted.** `cert_fetch_round_trip_resolves_via_seeded_first_hop` and
`cert_fetch_round_trip_with_real_responder` (`libs/wayfinder-test`) hand-built
OGMs at seqno 1000/2000 as a shorthand for "unambiguously the newest", against
a relay whose high-water for that node was in single digits. They now derive the
number from the relay's own table. Worth recording because the failure is the
honest kind: the tests were relying on a leap being accepted, which is precisely
what stopped being true.

### Deliberately not done here

- ~~**No counter for a resync firing, or for re-flood suppressed under a
  correction.**~~ **Shipped since**, as `seqno_resyncs` and
  `ogm_refloods_suppressed` on `NodeMetrics` — see §10.
- **`SeqnoBands` and `admit_seqno` are crate-private rather than wrapped in a
  per-space gate type.** A `OgmSeqnoGate`/`BroadcastSeqnoEntry` pair owning the
  `(high-water, watch)` couple would make "judged by the wrong bands" a compile
  error instead of a convention. Keeping the two callers in one crate and the
  machinery private buys most of that for none of the churn across the
  management-API projection and the Python bindings; the wrapper is the right
  move if a third space ever appears.

### Reproduced by

`red_team.py::attack_ogm_seqno_highwater_jam`, which flips `GAP` → `HELD`, with
its `BASELINE` entry in `sim/tests/test_red_team.py`. Unit-level coverage in
`libs/batman/src/engine.rs`:
`a_replayed_high_seqno_does_not_deny_a_live_originator_a_route` pins the
decoupling and `a_pinned_ogm_high_water_resynchronises_to_the_run_that_opened`
pins the correction, alongside the band edges, the `u32` wrap, a third party
attempting to cash in an honest run, the membership freshness gate, the eviction
stamp, and the restart recovery above. Note which of those the simulator can and
cannot reach: the scenario runs shorter than `OGM_SEQNO_RESET_PROTECTION`, so it
measures the decoupling only, and it now refuses to report `HELD` unless the pin
it depends on actually landed. The correction is pinned on a virtual clock
instead, where it is deterministic. The measurement runs with and without the attacker, so an
empty route table reads as *denied* rather than *never-converged* — the same
control the §8.7 unit tests use and the same hazard the root `CLAUDE.md` records
for benchmark fixtures.


---

## 8.12 A fanned-out challenge alarmed against an honest neighbor — **fixed**

Found live on 2026-09-10, on a USB-attached nRF52840 dongle, not by a sweep.
An **observability** fault rather than an authentication gap: nothing was
misrouted and nothing was admitted that should not have been. What it cost was
the signal.

### What happened

Three individually-correct behaviours composed into a false positive.

1. `poll_due_challenges` emits every next-hop challenge on **every** interface
   that may carry data (`link_may_tx`). That is deliberate and well defended:
   `get_egress_interface` resolves through a link-quality table written on
   frame *receipt*, before any auth verdict, so letting the router choose where
   a challenge goes hands an attacker a denial of service (its own doc carries
   the argument).
2. The trailer is tagged with the **destination's** pairwise key —
   `auth.tag_directed(dst, …)`.
3. `strip_directed` runs at the very top of `handle_mesh_frame`, and *verified
   every directed frame from a neighbor before anything checked whether the
   frame was addressed to this node at all*. This is the one of the three the
   fix changed; 1 and 2 are unchanged and still true.

So on a node with interfaces A and B, a challenge aimed at the neighbor on A
also goes out B. The neighbor on B receives a frame tagged with a key it does
not hold, fails to verify it, and raised `UnauthenticatedTraffic` against a
peer that had done nothing wrong — once per `seed_interval()`, forever, at the
`n − 1` rate derived below. Observed at exactly `link schedule`'s 32 s cadence
with `body_len=18`
(a 2-byte `BatmanNextHopChallengePacket` header plus a 16-byte nonce), across a
link measuring 0% loss over 5 probes.

It was never limited to the fan-out. Any **shared medium** — a raw-L2 link on a
real LAN segment, the LoRa broadcast medium, BLE advertising — means a node
routinely overhears its neighbors' unicasts addressed to *other* neighbors, and
each one took the same path to the same false alarm.

`wayfinder-alarm`'s design says an alarm system must not become the flood it
reports. This made `unauthenticated_traffic` fire continuously in **normal**
operation, so the one alarm that would report a real attacker was permanently
buried in expected noise — and an operator who sees it every 32 s learns to
ignore it.

### The fix

Not on the emission side; the fan-out is load-bearing for the reason in (1).

On the receive side instead. A **pairwise-tagged** frame is handed to one hop at
a time, and that hop is named by the link-layer `dst`: the final destination
rides in the BATMAN header. So a `Tag`/`NonceTag` frame whose `dst` is a unicast
address naming some other node was never for this hop — it is a fan-out copy, or
shared-medium overhearing — and `strip_directed` now drops it at `trace!` before
the verifier and before the alarm. The alarm is spent only on frames whose link
`dst` could mean this node and that fail their proof.

Three boundaries make that precise, and each is load-bearing:

- **Only the pairwise proofs.** `Fanout` is excluded. `verify_fanout` is an
  Ed25519 signature by `src` over the frame and takes no `dst` at all, so there
  the check would be a genuinely *new* refusal rather than a restatement of what
  the verifier already decides — and it would quietly promote "Signature form
  implies a group `dst`" into a receive-side invariant, where today it is only a
  property of the single emitter (`flush_mcast_groups` always broadcasts a
  merged frame). Nothing is lost: a fan-out frame overheard on a shared medium
  verifies, so it never reached this alarm in the first place. Pinned by
  `a_fanout_multicast_is_not_gated_by_the_link_dst`.
- **Never on a group `dst`**, which is why §8.7's asymmetry survives intact. The
  alarm therefore remains reachable under a group `dst` — the §8.7 attack shape
  still raises rows, bounded by `(kind, subject)` coalescing. What the alarm is
  no longer spent on is a frame handed to a *different hop*.
- **An unrecognised sub-type is the one place the premise does not hold.**
  `route_by_dest` treats the link `dst` as the end-to-end address, so this
  refuses its forward branch. That branch was already dead under auth — an
  end-to-end `dst` means the sender tagged with `K(sender, final_dest)`, which
  no intermediate hop can verify — so all this removes is the false alarm that
  came with the drop.

The drop sits *before* `verify_directed`, which buys one thing beyond ordering:
a sender that tags for this node while writing a third party's `dst` can no
longer advance this node's replay high-water from a frame that was not addressed
to it. (For an honest fan-out copy there was never anything to spend — a tag
keyed to someone else cannot verify, and the counter only advances on a
verifying tag.)

### Why this is not the dst check §8.7 removed

§8.7 ends "re-adding a dst check on ingress would reintroduce a decision keyed
on the attacker's own field", and this is a dst check on ingress. The
difference is which values it acts on, and in which direction it can move the
verdict.

- A **group** dst still passes to the verifier, exactly as before. That is the
  decision §8.7 removed and it stays removed —
  `a_tagged_unicast_is_accepted_even_under_a_group_link_dst` still holds.
- A **third party's unicast** dst is the new drop, and it only ever *narrows*
  what is accepted. An attacker choosing the field can write this node's
  address or a group address — both of which still face the full pairwise
  check — or some other node's, which drops its own frame. No value of it buys
  admission, so the field is not being trusted; it is being used to decline.

Read together, ingress is dst-blind *among the addresses that could mean us*.

One consequence to state plainly, since §8.9 leans on `UnauthenticatedTraffic`
as the visible symptom of an attacker's directed frames: while admission is
unchanged, **the detector's scope is now a field the attacker writes**. Putting
a third party's address in `dst` makes an injected directed frame drop at
`trace!` with no row. That costs the attacker delivery — the frame is refused
either way — so it buys silence, not access, and the case §8.9 actually depends
on is unaffected: a misissuance attacker has to address the victim node to be
routed, so `dst == self` and the row still appears. A group `dst` also still
raises. It is worth knowing that a keyless prober can now choose to be quiet
about frames that were going to be dropped regardless.

### The asymmetry in the report, explained

The report noted, unexplained, that the compose node raised this against the
dongle exactly **once** (count=1, consistent with the one-off restart re-anchor
`required_proof` documents) while the dongle raised it against the node every
32 s.

It follows from the emitter's **path-neighbor count**, not from anything about
the two nodes. `challenge_candidates` (`libs/batman/src/engine.rs`) walks every
*path's* `neighbor_ident` and dedups, so a node with `n` path neighbors puts
`n` challenges onto every interface each round — and a peer listening on one of
them can verify exactly one of the `n`. The alarm rate a neighbor sees is
therefore `n − 1` per round, where `n` is how many path neighbors the *sender*
has.

The report's own numbers fit that: the compose node showed `PATHS=2` with
candidates `5e:94:…` (the dongle, usb0) and `b6:10:97:…` (the CA, vpn0), so
`n − 1 = 1` — one CA-bound challenge onto usb0 per round, which is the
dongle's 32 s row. For the dongle to have stayed quiet in the other direction
it needs `n = 1`, the host being its only path neighbor; that is consistent
with the single count=1 row on the compose node (the one-off restart re-anchor
`required_proof` documents) but was inferred from the report rather than read
off the board.

What it is *not* is a `link_may_tx` suppression, the other candidate the report
raised: next-hop proof rides the `tx_data` gate, which is on for any link that
routes at all. That also settles the question the report attached to it — the
fix needs no board-only `LinkFeatures` path exercised, because the gate lives
in the shared `wayfinder-driver-core` receive path that all three driver shells
reach through `handle_mesh_frame`.

### Reproduced by

Unit coverage in `libs/wayfinder-driver-core`:
`a_fanned_out_challenge_for_another_neighbor_raises_no_alarm` — a challenge
genuinely tagged under a third node's pairwise key, received on a second
interface, raises nothing and is not answered — with
`a_failed_proof_addressed_to_this_node_still_raises` as the positive control (a
*verified* neighbor under this node's own link address with one flipped bit in
an otherwise genuine tag, so the pair differs in exactly the one field the gate
reads), and `a_fanout_multicast_is_not_gated_by_the_link_dst` pinning the
`Fanout` exclusion above.

The integration-level net matters more, because it is what would have caught
this before hardware did. `TestRouter` now holds a **per-node alarm board**,
scoped around the one place it runs engine code, so a multi-node test can assert
on what a node *reported* and not only on what it routed — the capability
`libs/wayfinder-test` lacked entirely, which is why an auth-on two-interface
fixture (`line_of_three`, used by `test_revocation_floods_and_shuns_node`) was
reproducing this bug on every run while passing.
`a_healthy_authed_mesh_raises_no_alarms` is the assertion: a credentialed,
lossless, unrevoked mesh must raise *nothing at all*. Reverting the gate turns
it red with the reported symptom — `UnauthenticatedTraffic` against an honest
neighbor, count climbing one per round.

## 8.13 An outsider transmitting from range: forgery held, airtime by design, certificate requests held

Every other outsider in the battery is a node with a link, which is a
generous stand-in for a radio: it reaches exactly its link's peers, with no
range, no collisions and no airtime. `Simulation.flood` now takes an
`Adversary` (a position and a radio, no node and no membership), so the
battery has the attacker a real deployment has. Two members sit 500 m apart
on a contended LoRa link (SF7, 500 kHz, pure ALOHA, half duplex, a 60 s
advert schedule), with an outsider at 250, 1500, 2500 and 5000 m from `hq`.
It floods junk at 1, 5 and 20 Hz for a minute while `field` streams data to
`hq`. Two sweeps, because they test different things: one sends random bytes
and unsigned forged OGMs, the other only lazy-distribution OGMs.

Every case below is judged over 20 seeds. A seed moves the members' advert
schedule, each node's tick phase and the junk's bytes, so a verdict that belongs to the code holds on all of
them; the certificate-request case once read `HELD` on seed 0 and `GAP` on
seeds 1 to 5. Seeds 6 and 16 are skipped in every case, because the mesh
delivers 83% and 73% in the quiet minute before the flood. That is not slow
convergence: `field` has its route by 39 s on all 20 seeds. On those seeds the two members' tick
grids start 2 to 9 ms apart, so whenever both have a frame queued in the same
tick, `hq` keys up inside `field`'s data frame and, half duplex with no
listen-before-talk, never hears it. A real pair of radios drifts out of that
alignment; the simulator's clocks do not (design 50). A seed is skipped only
when every lost quiet-minute frame was overlapped by `hq`'s own transmission,
and a case refuses a verdict if fewer than half its seeds measure.

Losses can also start after a good quiet minute with nobody attacking, so the
airtime case judges each minute against the same seed run with no flood. Seed 19
delivers 83% and then 70% in its next two minutes. `hq`'s own transmission
overlapped all 5 frames lost in the first. In the second it overlapped 4 of 9;
`field` never sent the other 5, because it had no route. The same alignment
makes `field` miss `hq`'s adverts, since it is sending data when they arrive.
It missed three in a row, and the route aged out 182 s after the last one it
heard (wf-cr8r).

Until wf-94t4 all 20 seeds ran the members on one advert schedule: it follows
from their keys, and the mesh root was fixed. Each seed now draws its own root.
No verdict moved. On seeds 20 to 219 as well, no forged originator was learned
and no transmission bound was exceeded. The airtime case does not hold on every
seed that far out. Of the 95 seeds among 0 to 99 that measure, two (24 and 89)
read `GAP`: `field`'s route ages out 36 to 42 s after the flood stops, so that
minute delivers 67% and 53% against 90% and 93% with no flood. A flood from 1500 m
that costs no data while it runs is enough. It is seed 19's loss with one advert
taken by the flood: `field` had already missed the two adverts before it, and
the members' own data cost it the one after, so the one it missed during the
flood was the only one left to renew the route. It was the same before design
36's delivery check (#596). On seeds 21 and 51 the
mesh does not deliver in the quiet minute, for reasons other than lockstep, and
the case raises.

Every forged OGM claims to be relayed by a member: its link source alternates
between `hq` and `field`. Since #165 an open mesh routes only over a neighbour
it has seen work both ways, and an outsider that only transmits never echoes,
so an OGM stamped with its own MAC is refused by an open mesh as well, and
proves nothing about the signature check. Each member already sees the other
work both ways, so the spoofed frame reaches route selection. It is also the
frame a real outsider would send to get past #165.

**Forgery: held.** No member held a route to the forged originator at the end
of the flood in any of the 216 runs (12 points on each of 18 seeds). An open
mesh in the same places does, at every in-range distance on every seed, which
is the control: the frames reach the routers, and the signature check refuses
them. Refusing them is also free on the air. The members sent at most 43
frames in the flooded minute, never more than 6 over the same seed's quiet
minute (37 to 42), so unsigned OGMs and garbage do not buy the members'
airtime.

**Airtime: by design.** Authentication cannot keep a frame off the air.
Between the members at 20 Hz the outsider holds 67% of the air, and delivery
falls to 0 on every seed. At 5 Hz it depends on the seed's timing, from 0 to
100%. From 2500 m on, a member's own frame out-powers the junk by the capture
margin in both directions, and the case holds delivery there to 90% or more of
the same minute with no flood, at every rate on every seed. 1500 m is judged as
a jammer with the same duty, because there capture holds in one direction only.
The outsider is 1000 m from `field`, so `hq`'s adverts arrive only 6.02 dB over
one junk frame, and the medium sums overlapping junk against a 6 dB margin: two
overlapping frames take an advert. At 20 Hz `field` lost every advert of the
flooded minute on seeds 0, 1, 2, 11 and 24, and at 2500 m (12.04 dB) none.
Delivery at 1500 m then holds only while `field`'s last advert lasts. That was
always so, and #777 (wf-7nen) only moved which draw shows it: over seeds 0 to
299 at 20 Hz, delivery under fire fell below 90% at 1500 m on 0 of 289 seeds
before it and 1 of 286 after (seed 11, 55%), and at 2500 m on none either side.
After the flood stops, delivery is what it is with no flood,
because nothing the outsider sent left state behind. That is the cost a jammer with the same
duty would impose, which §4 already counts as the floor ("which jamming
already achieves"). The verdict turns to `GAP` if delivery fails to recover,
or if an outsider that capture or range should defeat still costs delivery.

**Certificate requests: held (#194).** A lazy-distribution OGM carries an
8-byte fingerprint in place of the certificate. A member cannot refuse one it
does not recognise on sight, because that is also what a genuine newcomer's
first OGM looks like, so it answers with a `CertReq` to the link source. The
outsider sends unsigned OGMs for one made-up originator, each with a fresh
random fingerprint and a random signature. `OgmAuth::build_cert_request` used
to treat a fingerprint that differed from the in-flight request's as a
rotation and restart that request's backoff and retry budget, so every frame
was answered, and a `CertReq` (the requester's certificate and a signature) is
larger than the frame that provoked it. The members sent up to 826 frames
against 45 in a quiet minute (1500 m, 20 Hz), and their own requests then
collided with their data until delivery fell to 7%.

The fix has two parts. A fingerprint change no longer restarts the fetch: a
`CertReq` names only the originator, and the reply carries whatever
certificate it holds now, so the fetch in flight answers a rotation as well.
And retries of one fetch back off exponentially (5, 10, 20, 40, 80 s), so a
fetch that is never answered costs six requests over 155 s, about 2.3 a minute,
however fast its `NeedCert`s arrive. The first retry is as prompt as before,
which is what recovers one lost request or reply.

That figure was first judged on seed 0 alone, against a quarter over a quiet
minute's member frames: 51 against 45, held in all 12 runs. It was one draw.
Seed 0's quiet minute happens to carry 45 frames where most seeds carry 38 to
41, and the four requests a member makes in the flooded minute are close to a
fifth of a quiet minute on this LoRa schedule, so over seeds 1 to 5 the same
code read GAP in 40 of 60 runs. The case now runs 20 seeds and counts the
requests on the wire. It holds them to one fetch's schedule (attempts at 0, 5,
15 and 35 s, so 8 for both members in the minute) and holds every other
member frame to the quarter-over bound. Measured over the 17 seeds whose
quiet minute delivers: exactly 8 requests in every in-range run at 1, 5 and
20 Hz alike, other frames at most 45 against 38 (the extra are next-hop
challenges and responses the junk collided with), and no forged originator
learned. That price, 8 requests a minute for each made-up originator, is the
one #194 chose, and it is the one the case pins. The fresh-originator outsider
below sends 32 requests in the same minute, which is the control that the
bound still sees amplification.

Those challenges and responses are now held to their own schedule too, in both
certificate-request cases. A member re-proves its neighbour once per `i_max`
and retries a proof the junk destroyed after 10, 20 and 40 s, so both members
send at most 6 challenges in the minute, whatever the outsider's rate. Left in
the quarter-over bound, they put `main` at 47 frames against a limit of 47.5,
and design 36's 8 bytes in the response moved one run in 204 past it (seed 10,
250 m, 5 Hz). Over seeds 0 to 99 and both cases, no run sends more than 6
challenges, and the remaining frames are at most 12% over the quiet minute.
That is 2,208 runs on 92 seeds. The sweep skips the other 8 (6, 16, 19, 32, 39,
71, 79 and 88) because the mesh was not delivering before the flood began: every
data frame lost in their quiet minute was overlapped by the receiver's own
transmission, the simulator's tick lockstep that `QuietMinuteLost` describes.
None was left out for exceeding a bound. Measured anyway, their 192 runs send at
most 4 challenges, and never more remaining frames than the quiet minute.

**Fresh originators: held since design 39 (#197).** The bound above is per
originator. An outsider naming a fresh originator MAC per frame took one
in-flight slot for each, up to `MAX_IN_FLIGHT_CERT_REQUESTS` (16 on a host),
and a full table refused a genuine newcomer's fetch until a slot was
reclaimed. Measured with the same sweep, each frame naming a new random
originator, on seed 0: the members sent 71 to 76 frames in the flooded minute
against 45 in a quiet one, over the quarter-over bound in all 9 runs in range,
and delivery fell to 73% at 1500 m and 1 Hz, where the outsider's own frames
alone leave it at 97%: the members' own requests collided with their data.

Design 39 put every `CertReq` a member builds behind one token bucket (a
burst of 2, then one per 30 s) and has a lazy node announce its certificate in
full on its first three OGMs and every eighth after, so the fetch is a
fallback. Over 17 seeds the members now send at most 6 requests in the flooded
minute, exactly what the one-originator case costs, against the 8 its bound
allows, in 0 of 204 runs over; their other frames stay within a quarter of a
quiet minute in every run, and the worst delivery with the outsider at
2500 m, where capture holds both ways, is 93%. At 1500 m it is 53% (seed 11,
20 Hz), the same draw where `hq`'s adverts do not capture at `field`, so that
figure measures the junk and not the members' requests.
The case is judged by the one-originator case's bounds, which its own
docstring argues (a quarter-over bound on the *total* turns on Trickle's phase
in the quiet minute rather than on the code). What the attacker keeps is a
delay: while it holds the budget, a member learns a new certificate from an
announcement or a beacon rather than by asking (design 39 §5.4).

### Reproduced by

`red_team.py::attack_outsider_from_range_forges_nothing` (`HELD`),
`attack_outsider_from_range_spends_airtime` (`BY_DESIGN`) and
`attack_outsider_from_range_buys_cert_requests` (`HELD`, #194) and
`attack_outsider_from_range_names_fresh_originators` (`HELD`, #197, design 39), with their
`BASELINE` entries. `test_security.py::
test_an_outsider_on_the_air_is_heard_and_only_an_open_mesh_believes_it` pins
the forgery verdict's reason as a pair of runs that differ only in whether
the mesh is authenticated.

## 8.14 A member jammed through the revocation flood kept trusting the revoked node — held since design 68 (#296)

**Held.** Every OGM now carries a signed hash of the revocations its sender
holds, and a neighbour whose hash differs is offered them again, at growing
intervals (design 68 §3.4). In all four cases below the victim still misses the
order while the jammer is on, and learns it afterwards. From then on it no longer
admits the revoked member and takes none of its data. A jammer
that never stops still denies it, as it denies everything else (§8.13), and the
cases below show how cheap that is. Replaying a member's old OGM starts such an offer
too, so each link has a limit on them (design 68 §6,
`attack_replayed_ogms_keep_revocations_on_the_air`).

**On LoRa a few victims wait longer.** The median victim learns the order 14 s
after the jam, and the slowest of 1,000 after 201 s. After 125 s, 6 of 1,200 still
lack it (0.5%, reactive jammer), because on this busy channel several of the
neighbour's tries in a row can be lost. With no jammer, none of 100 seeds was late.
It was 8.5% of 20,000 seeds until the first six waits between tries stopped growing
(wf-rwt8, design 68 §4.2).

So each LoRa case is judged on 20 seeds, and at most 1 may be late. A sound build is
over that on one set of 20 in about 220. The limit was 5, set when 8.5% were late,
and it would have passed the slow repair that wf-rwt8 fixed. Measured on two routers
broken on purpose:

| router | late, 125 s after the jam | late among the case's 20 seeds |
|---|---|---|
| `main` | 6 of 1,200 | 0 |
| the waits before wf-rwt8 | 70 of 1,000 | 2 |
| no repair | 194 of 200 | 20 |

The catch in the second row is partly luck: at that share, six sets of 20 in ten
pass. Reactive and spread give the same result on nearly every seed, so the three
cases are not three independent measurements.

**Each seed draws its own advert schedule** (wf-chj7). Until then every seed ran the
four members on one, as the outsider cases did (§8.13). No verdict moved: with
each of the four jammers, none of the 20 seeds is late, before or after. On
the one schedule 11 of 1,200 seeds were late, against 6 now, which is too small a
difference to tell from chance. The figures in the paragraph below, and in the
finding after it, are from that one schedule.

*What design 36's delivery check cost, measured before wf-rwt8.* Over 30,756 seeds on
each build, 8.0% were late without the check and 8.7% with it (+0.7 ± 0.2). The
median stays 16 s. No node refused a next hop in any of the 20,000 runs watched
for it. The cause is the extra proof round before a neighbour's first proof
counts (design 36 §4.4): with only that taken out, 1,000 of 1,000 seeds gave
exactly the result they give without the check.

**The rest of this section is the finding as it was measured before the fix.**

A revocation reaches the mesh as a burst. Each member that ingests it
re-advertises it on its next `REVOKE_FLOOD_BUDGET` (6) OGMs, then keeps the
record but stops offering it. If a member hears none of that burst, nothing
re-offers it while the member stays up. Design 03 does not cover this case.
Its §3.1 persistence keeps only what a node already held, and its peer
catch-up (§3.7) and CA pull (§3.4) are triggered at boot. Whether a node also
re-checks without rebooting is its open §10.5.

An outsider with an `Adversary` radio (`Simulation.jam`) needs no key and no
frame to exploit that. The scene has four members on a 2.4 GHz free-space
radio with no fading: `hq` and `field` 200 m apart, `victim` 200 m past
`field`, and a captured `rogue` (`Simulation.compromise`) in earshot of
`field` and `victim`. The operator revokes `rogue` through `hq` alone, and
the mesh floods the order on. A 1 mW jammer 5 m from `victim`, on the two
links it hears the flood on, keys up when the order is issued and stays on
for 10 s. Measured two minutes after the jam ends: `field` holds the
revocation, while `victim` does not. `victim` still admits `rogue`, routes to
it, and accepts 100% of its data. The control run without the jammer has
`victim` holding the revocation and accepting 0%. Five seconds of jamming is
also enough.

This is not the availability loss §8.13 accepts. The victim is dark for
seconds and fully back after that. What the jam buys is a revocation that
never takes effect on one node until the revoked certificate expires, which
is an integrity failure. #296 sets out three fixes and recommends one: a
revocation-set digest carried in OGMs, which closes the hole at the first OGM
the victim hears after the jam, with a periodic CA re-check (§10.5 answered
"periodic") as the backstop. It is a revision of design 03 and waits for Ben.

**The same jam, paid for by the frame.** A jammer does not have to radiate
for the whole window. On a LoRa link a frame's preamble outlasts a reactive
jammer's 1 ms reaction, and a preamble has no coding to recover a lost
symbol, so a jammer that keys up only on hearing a frame denies each frame it
hears. The scene moves to SF7/125 kHz LoRa at 915 MHz on an OGM schedule
that link has room for, (1000, 10000) ms rather than the wired (200, 2000)
(#340: on the wired schedule the link is saturated and the flood never reaches
even `field`, jammer or not). The same 1 mW jammer listens from the moment the
order is issued for 30 s, three `i_max`, since the slower schedule stretches
the flood's burst; at 20 s the victim still catches one of `field`'s
emissions, and from 25 s on it does not. Keying 10 ms bursts on each frame on
the victim's two links, it radiates for 0.77 s (2.6% of the window), costs the
victim 44 receptions, and the victim again misses the revocation and still
takes 44% of the revoked member's data. The control run on the same links has
the victim holding the order and taking none of it; the rest of the stream is
lost on the LoRa links, not to the jammer, which is off a minute before the
stream starts. Any fix whose price argument is "the attacker must jam through a
window" should be priced per frame in that window instead: design 48 (#319)
prices defeating its re-offers as up to `3 x i_max` of jamming each time, and
a `3 x i_max` window is what this case listens through.

**The same jam, with no receiver, at 1% duty.** The reactive jammer's
receiver buys it nothing. A jammer that never listens and radiates 0.2 ms in
every 20 ms stays within EU 868 MHz's 1% duty-cycle limit. It is a
purpose-built pulse transmitter, not a LoRa radio: a LoRa radio cannot
radiate a 0.2 ms burst, since its shortest packet at SF7/125 kHz is 25.9 ms,
and at 1% it could send at most one every 2.6 s. That is a different jammer,
and this case does not run it. The pulse's period is shorter than that
shortest packet, so every packet the victim hears takes a pulse wherever it
starts. Each pulse covers a fifth of a 1.024 ms symbol, and the simulator
weighs a burst by its share of the symbol's energy. The jammer is about
32 dB closer to the victim than `field` is, against the members' 14 dB more
power, so that share still comes within the 6 dB capture margin of the
signal. One lost symbol in a preamble, or in a payload block at CR 4/5, loses
the packet. Over the same 30 s window and the same scene, it radiates for
0.30 s (1.0%), less than the reactive jammer's 0.77 s, costs the victim 45
receptions, and the victim misses the revocation and takes 52% of the revoked
member's data. A higher coding rate does not save the flood: at CR 4/7 and
4/8 the victim still misses it while the control at the same rate delivers
it, because a preamble has no correction and a 20 ms period lands in most
12.5 ms preambles.

The result rests on the simulator's capture model, which
`sim/scenarios/pulse_jam_sweep.py` states: a symbol is lost when the pulse's
share of its energy comes within the 6 dB co-channel capture margin. That
fits a LoRa-like interferer. Against a noise-like burst a real demodulator
has processing gain (it demodulates down to about -7.5 dB SNR at SF7), so the
pulse would need to be far longer, and how a real demodulator treats a burst
a fifth of a chirp long has not been checked against this model. Under that
assumption, the attacker's price per `3 x i_max` re-offer window in design
48 is no more than 1% of the window in airtime, blind, with no receiver and
no timing. The price is the model's, not a measured radio's.

**The same jam, against a hopping link.** Frequency hopping is the radio's
own answer to a jammer (#264), so it is worth asking whether it closes #296
without a protocol change. It does not. The case moves every link of the
LoRa scene onto 64 channels of 125 kHz across 902-928 MHz, 0.4 s on each,
every member hopping in perfect step (rendezvous is not modelled, so this is
the most hopping could do). A 1 mW jammer parked on one channel, continuous
or reactive, no longer denies the flood: the victim hears the order from the
emissions on the other 63 channels. The reactive one was measured on every
hop order and parked channel tried (hop seeds 0-4, every fourth channel: 80
runs) and the victim held the order in all of them. The attacker's
better play is the partial-band jammer (#263, #266) spread over the whole
26 MHz span. Listening across the span, a reactive jammer hears every frame
whatever channel it starts on, so hopping hides nothing from its receiver.
Its noise is spread over the span as well, and it buys back the 23.2 dB that
costs (span over channel width) with about 200 mW instead of 1 mW, well
inside a 1 W ISM limit. Since it radiates only on the frames it hears, the
boost costs power, not airtime: it radiates for 0.77 s of the 30 s window
(2.6%), costs the victim 44 receptions, and the victim misses the revocation
and takes 44% of the revoked member's data, the fixed-channel reactive
jammer's figures exactly. In this scene the boost is not even needed: the
jammer is about 32 dB closer to the victim than `field` is, so 1 mW spread
over the span still denies the flood, with 1 to 2 dB to spare (at 1 dB below
1 mW it still does, at 2 dB below it does not). Hopping
moves the price of a continuous jammer (`sim/scenarios/hopping_sweep.py`);
against one that listens before it transmits it buys only the 1/n bound on a
jammer parked on one channel. It is not a fix for #296, and design 48's
pricing does not change on a hopping link.

### Reproduced by

`red_team.py::attack_jammed_through_the_revocation_flood` (`HELD`, #296), with
its `BASELINE` entry. The case raises rather than returning a verdict when its
control run does not deliver the revocation to `victim`, or when the jammed
run's flood never gets past `hq`. Either failure would otherwise credit the
jammer with a flood that never reached the victim.

`red_team.py::attack_reactively_jammed_revocation_flood_on_lora` (`HELD`,
#296) is the reactive variant, with the same two checks on its LoRa control
run plus one more: the victim must have lost receptions to the jammer. Its bar
for "takes the revoked member's data" was the control's 0% rather than the
continuous case's 50%, since on 125 kHz LoRa even an accepted stream arrives
at about half. It and the two LoRa cases below are now judged on 20 seeds, with at
most 1 late (above), and "late" means the victim lacks the order or still admits
the revoked member.
`test_a_reactive_jammer_denies_a_revocation_only_while_it_jams`
pins its price, under 5% of the window, at the PHY's default bandwidth.
`red_team.py::attack_pulse_jammed_revocation_flood_on_lora` (`HELD`, #296) is
the pulsed variant, with the reactive case's three checks.
`test_a_one_percent_pulse_jammer_denies_a_revocation_only_while_it_jams`
pins its claim and its reason: the pulse is within 1% duty, its period is
shorter than an empty packet's airtime, the victim's receptions are lost to
the jammer, and it radiates for less than the reactive jammer does.
`red_team.py::attack_spread_jammed_revocation_flood_on_hopping_lora` (`HELD`,
#296) is the hopping variant, with the reactive case's three checks run on
the hopping control.
`test_hopping_keeps_the_revocation_flood_from_a_jammer_parked_on_one_channel`
pins what hopping does buy, against a continuous and a reactive jammer on one
channel, and
`test_a_reactive_jammer_spread_over_the_hop_span_denies_a_revocation_only_while_it_jams`
pins the jam with its reason and its price, under 5% of the window.
`test_the_lora_revocation_scene_carries_the_order_with_no_jammer` pins the
control at 125, 250 and 500 kHz, so the scene cannot drift back into
saturation (#340).

## 8.15 A captured member: holding a gap, selective forwarding and silence held

Every other attacker in the battery holds no key, or holds a key the mesh
should refuse. This one holds a genuine one. `Simulation.misbehave` applies an
`Insider` (`sim/src/wayfinder_sim/insider.py`) to a member's egress: its
router, certificate and keys are untouched, and its firmware decides which of
the frames the router produced go on the air. Nothing is forged, so nothing
fails a signature or a tag.

The setup is an authenticated diamond on a perfect wire. `field` reaches `hq`
in two hops through `relay`, or in three through `d1` and `d2`. `field`
streams to `hq` at 10 Hz, and at 40 s `relay` is captured.

**Selective forwarding: held.** The firmware relays every advert, challenge
and response, and drops every data frame. The route stays
`field->relay->hq` at TQ 235, the same as before the attack, and delivery
falls from 100% to 0% until the delivery alarm below moves it (about 80 frames
withheld). Without that alarm the honest three-hop path is up the whole time
and never chosen. Each check the
mesh has passes honestly: the relay's OGMs are its own and signed, and the
next-hop proof is answered by the node that holds the key. Membership says who
may route, not that they deliver.

This is not a flaw in any one check, and nothing in the credential plane can
close it. Design 36 sets it aside as a non-goal (§2): a member that accepts
directed frames and drops them onward passes a per-hop delivery count, so its
tail is an end-to-end problem for the data-plane signal of roadmap 2.1 (ml
lane). In the diamond, `relay` receives every frame `field` sends it, so a
per-hop count kept at `field` passes it too, and this verdict stayed `GAP`
when design 36 shipped.

Design 46's end-to-end reports do see it. With every link tracking its data,
`field` raises `data_not_delivered` against `relay` 8.0 s after the attack.
Under design 46 alone the route did not move and delivery stayed 0%, so the
verdict stayed `GAP`: an alarm does not deliver the data. Design 71 (#652) ranks
a next hop last while its delivery alarm is up, so `field` now moves to
`field->d2->d1->hq` (TQ 225) and delivers 86% over the minute, counting the
outage before the alarm: `HELD`. The verdict turns back to `GAP` if the route
stays on `relay` and delivery stays below 50%. With tracking
off, the default, there is no alarm at all, and that is a case of its own
(`attack_insider_drops_where_nothing_is_tracked`, `GAP`). It also stands for a
flow drawn onto a first link that does not track (design 46 §4.2).

**Silence: held.** The firmware transmits nothing, control included. To its
neighbours that is a member that died. Its OGMs stop, its path ages out, and
`field` moves to `field->d2->d1->hq`: delivery is sustained again 4.0 s after
the attack, and 93% over the minute counting the outage. The attacker's gain
is that outage, which a power failure would cost as well. The verdict turns to
`GAP` if the route stays on the silent relay or delivery never recovers.

**Holding every frame: a gap.** The firmware drops nothing and holds every
frame it would send for 1 s, control included (`Insider.delaying(1000, None)`,
#126). Order is kept, so every advert, proof and data frame arrives, late and
genuinely signed. The route stays `field->relay->hq` at TQ 235, delivery stays
100%, and every packet arrives 1.00 s later than before the attack (median,
1,471 frames held). Nothing in the mesh measures latency, so nothing sees it.

Two limits on what the attacker can do, both measured in the same diamond
(not in the battery):

- *Holding past about 2 s costs it the route.* With a hold of 1.25, 1.5 and
  1.75 s the route stays on `relay` at TQ 235 and no frame is lost. (The
  measured delivery, 99.5%, 99.2% and 98.6%, falls short only because the
  run ends 1 s after the last counted send: frames sent in the window's last
  *h* − 1 s are still in the relay's queue when it stops.)
  At 2 s the relay's OGMs arrive too late to keep its path, and `field` moves
  to the three-hop path, whose latency is a hop's, not the hold's. In this
  topology 1.75 s per packet is roughly what a captured relay can add without
  being routed around.
- *The replay window is not a limit on it.* Holding data alone, while the
  relay's own control traffic overtakes it, loses held frames to design 32's
  time bound past T = 1 s (32.5% lost at 2 s). That is an artefact of where
  the simulator holds a frame: after the router has tagged it. A captured
  firmware can hold the plaintext and have the router tag it on release, which
  no replay window can tell from a fresh frame. So the case holds everything,
  which keeps the order and stays inside the window, the same as a pre-tag
  hold would.

The fix is in the same place as selective forwarding's: an end-to-end signal.
A delivery count alone would not catch this one. Design 46 (#293, proposed)
counts frames delivered, and every frame here is delivered, so the signal
would need a latency component as well as a count. The verdict turns to `HELD`
if the route moves off `relay`, its TQ changes, delivery falls below 90% or
the added latency falls below 0.9 s.

### Reproduced by

`red_team.py::attack_insider_selective_forwarding` (`HELD`),
`attack_insider_goes_silent` (`HELD`) and `attack_insider_holds_every_frame`
(`GAP`), with their `BASELINE` entries. All three read one run each from
`_insider_run`, which refuses to report a verdict if the stream was not going
through `relay` before the attack.
`test_insider.py::test_selective_forwarding_drops_data_while_the_route_looks_perfect`
and `test_a_delaying_relay_delivers_late_while_the_route_looks_perfect` pin the
primitive's own behaviour on a three-node chain.

---

## 8.16 The same member against delivery reports

Design 46 has the destination report what arrived, and the source raise an alarm
against the next hop whose data does not. These cases (wf-l9q7) ask what a
captured member can do to those reports. All are on a signed mesh over perfect
wires, so every loss is the attacker's. All but the fourth give the same verdict on
the battery's own schedule and on three drawn ones.

| The captured member | Verdict | Measured |
|---|---|---|
| forwards each header with its payload zeroed or stripped | `HELD` | blamed after 8.0 s, as when it just drops |
| drops the data and replays recorded data and reports | `HELD` | blamed after 8.0 s; replaying while it carries everything blames nobody |
| drops only the reports of a flow it does not carry | `BY DESIGN` | the honest `good` is blamed after 7.2 s; all data arrives, route unmoved |
| replays old data to hold all 32 of `hq`'s rows | `BY DESIGN` | a member that starts then blames the honest `good` after 8.0 s; all data arrives, route unmoved |
| sends a recorded packet again, 45 s later | `GAP` | `hq`'s host is handed it a second time, tracked or not |
| drops a flow's reports to take it, then drops 4 of every 8 | `GAP` | the honest `N` is blamed and the flow moves to the attacker; 62 to 63% delivered (mean of 4 seeds, 730 s), where design 71 accepted 75% |

**What it cannot do** is drop data and have it read as delivered. That takes the
end-to-end key, which only the two ends hold.

**What it can do** is have an honest relay named. Both ways are limits design 46
states (§4.2, §4.4) and Ben accepted. They are `BY DESIGN` only while the alarm
is all they cost: both cases turn to `GAP` if the route leaves `good` or a
packet is lost. **So a change that routes by this signal (design 71) meets them
here**, and has to answer them.

**The chosen flow** is the case design 71 §5 found, and its decision 2
accepted at 75% delivered on that flow, the mean of 8 runs to 730 s (66 to 82).
`S` has two relays to `D`; every report crosses `M`, the captured one. `M`
passes the flow's reports only once it has carried 40 of its frames in a row,
so the honest `N` reads as failing and the flow moves to `M`, which then drops
the first 4 of every 8 by number. That keeps `M`'s own alarm just under its
threshold. The case is measured as §5 was, a mean over seeds to 730 s: a
single run moves by up to 8 points, and before about 400 s `S`'s alarm on `M`
has not yet acted in some seeds. On the built router (#652) the mean of 4
seeds is 62 to 63% from any of seeds 0 to 3, so it costs more than was
accepted: `GAP`, wf-c8vn. The verdict is judged on delivery alone: `BY DESIGN`
at 75% or more, `HELD` at 99% or more (the flow was not lost; tracking off
delivers 99.9%). How much of the flow `M` carries is reported, not judged:
§5's accepted run sent it 51%. It needs a layout where all of `D`'s reports
cross the attacker, and tracking on; on design 71 §4's random fields the same
dropper costs about a point.

**The repeated packet** is open: wf-7yh3 asks whether the destination should
refuse it. The attacker needs a member's keys, and can repeat only what it
carried, but at a time of its choosing. The verdict follows that decision.

Reproduced by `attack_insider_forwards_junk`,
`attack_insider_replays_over_its_dropping`,
`attack_insider_drops_delivery_reports`,
`attack_insider_holds_every_delivery_row`,
`attack_insider_takes_a_chosen_flow` (which runs `sim/scenarios/chosen_flow.py`)
and `attack_insider_replays_a_packet_to_the_host`.
`test_a_chosen_flow_is_judged_on_delivery_against_design_71s_mean` pins where
that verdict turns.
`test_nobody_is_blamed_while_the_relay_is_honest` is the control for the false
alarms.

---

## 9. Key file map for the implementer

| File | Gaps | What changes |
|------|------|--------------|
| `libs/wayfinder/src/auth.rs` | 3 | `cache_neighbor`, `live_neighbor`/`evict_expired_neighbors`, `set_time`, `tag_directed`, `verify_directed`, `neighbor_cert`, `neighbor_x_pubkey` |
| `libs/wayfinder-auth/src/cert.rs` | 4 | `verify_cert` MAC/key check — done |
| `libs/wayfinder-auth/src/error.rs` | 4 | `AuthError::MacKeyMismatch` — done |
| `libs/wayfinder-server/src/authority.rs` | 4 | `check_mac_derives_from`, applied by `submit_csr` (a `Rejected` outcome) and `approve_csr` (an `Err`) — done |
| `bins/wayfinder-ctl/src/cert.rs` | 4 | `issue` (`--mac` cross-check), `approve` (CSR MAC check) — done |
| `bins/wayfinder-ctl/src/auth.rs` | 4 | `auth enroll`'s `--mac` becomes a cross-check — done |
| `bins/wayfinder-ctl/src/csr.rs` | 4 | `csr request` derives the subject instead of reading `node_id` — done |
| `bins/wayfinder-web/src/enroll.rs` | 4 | the same derivation, for the dashboard's enrollment — done |
| `bins/wayfinder-tap/src/main.rs` | 4 | one up-front identity-seed resolution; the MAC and the mgmt-TLS identity both derive from it — done |
| `libs/wayfinder-server/src/adapter.rs` | 4 | `set_auth`'s in-place MAC check is now subsumed by the binding; kept as the guard against a cert for another key — done |
| `libs/wayfinder-driver-core/src/lib.rs` | §7 | `tag_directed_into` counter + `warn!` → `trace!` (line ~215) |
| `libs/wayfinder-embedded-driver/src/lib.rs` | 2 | wall-clock source, once §2's question is settled (see line 467) — **not** needed for §4's fix |
| `libs/wayfinder/src/auth.rs` | §4 | the challenge/response pair over `frame_tag` + the pairwise-key cache |
| `libs/batman/src/engine.rs` | §8.6 | `handle_broadcast`'s dedup step — done (issue #31) |
| `libs/batman/src/lib.rs` | §8.6 | `BroadcastSeqnoEntry::admit` and its three constants — done (issue #31) |
| `libs/batman/src/engine.rs` | §4 | gate `best_next_hop` promotion (`handle_rx`'s incumbent/challenger comparison) and both selection paths (`next_hop`, `lookup_route`) on a proven next hop |
| `libs/batman/src/wire.rs` | §4 | `BatmanPacketType` variants for the challenge and its response |
| `sim/tests/test_security.py`, `sim/tests/test_adversary.py` | all | the gap tests flip from asserting the gap to asserting the fix |
| `sim/scenarios/red_team.py` | all | verdicts flip `GAP` → `HELD` |
| `sim/tests/test_red_team.py` | all | `BASELINE` flips with the verdicts it pins |
| `libs/wayfinder-driver-core/src/lib.rs` | §8.7 | `required_proof` (named `requires_pairwise_tag` when §8.7 was written; replaced `is_cert_control`), applied by both `strip_directed` and `tag_directed_into` — done |
| `libs/wayfinder/src/auth.rs` | §8.10 | `has_live_key` — the predicate the engine reconciles proofs against — done |
| `libs/batman/src/engine.rs` | §8.10 | `retain_proven`: drop proofs whose key is gone and recompute selection in the same call — done |
| `libs/wayfinder/src/lib.rs` | §8.10 | `set_auth_time` — the seam holding both halves, and the only correct way for a shell to set the auth clock — done |
| `libs/wayfinder-driver/src/driver.rs`, `libs/wayfinder-tick-driver/src/lib.rs` | §8.10 | both shells that set the clock go through the router (the embedded shell sets none); each also records the local-send failure the sweep made reachable — done |
| `libs/batman/src/lib.rs` | §8.11 | `SeqnoBands`/`admit_seqno` (the shared three-arm decision, `BroadcastSeqnoEntry::admit` delegating to it), the `OGM_SEQNO_*` bands, `OriginatorRecord::resync_watch` — done |
| `libs/batman/src/engine.rs` | §8.11 | `handle_ogm`: the high-water gates re-flooding and membership freshness; path learning and selection are judged separately; a first sighting seeds — done |
| `libs/wayfinder-test/src/integration_tests.rs` | §8.11 | the two `cert_fetch_round_trip_*` tests derive their injected seqno from the relay's high-water — done |
| `libs/batman/src/lib.rs`, `libs/batman/src/engine.rs` | §10 | the three counters, their accessors, and the recording sites; `BroadcastSeqnoEntry::admit` returns its admission so both seqno spaces count alike — done |
| `libs/wayfinder-protos` | §10 | `NodeMetrics` fields 20–22 and the `NodeMetricsData` dispatch — done |
| `libs/wayfinder-server/src/adapter.rs` | §10 | the projection, and the test for it — the smoke test answers from a `Mock`, so it cannot reach this layer — done |
| `bins/wayfinder-ctl/src/output.rs`, `bins/wayfinder-tui/src/ui.rs` | §10 | CLI and TUI rendering — done |
| `libs/wayfinder-driver-core/src/lib.rs` | §8.12 | `strip_directed` drops a directed frame whose link `dst` names another hop, before the verifier and before the alarm — done |
| `libs/wayfinder/src/router_ops.rs` | §8.12 | `RouterOps::self_ident` — how the shared receive path learns which `dst` means "this hop" — done |
| `libs/wayfinder-test/src/test_router.rs` | §8.12 | a per-node alarm board scoped around `step_schedules`, plus `TestRouter::alarms` — the reporting-path assertion the suite had no way to make — done |

---

## 10. Observability for the three residuals

Added after §8.10 and §8.11 shipped, because both closed their gap while leaving
a *residual* an operator could not see — and each review of those changes asked
for the same thing independently, which is usually the signal that the answer is
one piece of work rather than three afterthoughts.

Three counters on `NodeMetrics`, all fed from state in the `no_std` core so an
embedded node reports them with no host-side tally:

| Field | What it names | Whose problem it is |
|---|---|---|
| `seqno_resyncs` | this node concluded its *own* record was wrong and threw it away | its own — usually benign (a member rebooted), fast-growing only under a sustained replay |
| `ogm_refloods_suppressed` | OGMs it declined to pass on while a high-water was under correction | **everyone behind it** — they lose the route with nothing on their side to explain it |
| `proofs_swept` | proofs dropped because the key behind them went | its own — lapsing certificates, or a key cache churning under pressure |

`seqno_resyncs` counts **both** sequence-number spaces. The broadcast one has
been equally silent since §8's item 6, and since both are judged by one
`admit_seqno` there is no honest way to instrument one and not the other. That
is what made `BroadcastSeqnoEntry::admit` return its `SeqnoAdmission` instead of
a bare "flood it": the resync fact was being discarded at the one place the two
spaces can be counted alike.

**Counts, not rates, against this repo's default.** `RateEstimator`'s memory is
five seconds (`RATE_TAU_SECS`), and these events are bounded by a thirty-second
protection window or by key evictions minutes apart — a smoothed rate would read
zero at nearly every poll, so an operator would see nothing at all unless they
sampled within a few seconds of the event. The existing `oversize_drops`
counters already make this distinction: rates for traffic, counts for rare
faults. The reasoning is repeated at the accessor, the proto field and the TUI
row, because it reads as an oversight otherwise.

**What is still not covered.** The two eviction paths that *cause* a swept proof
— `evict_expired_neighbors` and `cache_neighbor`'s full-table overwrite — are
reported at their branch point only as a `debug!` for the first. The second,
the saturation case, has raised `AlarmKind::TableSaturation` since wf-d4op.

Not surfaced on the web dashboard's metrics tab, which shows a curated subset
that already excludes the sibling drop counters (`untaggable_drop_rate`,
`oversize_drops`) — three fault counters do not belong on the view built for
non-technical users while their siblings are absent from it.
