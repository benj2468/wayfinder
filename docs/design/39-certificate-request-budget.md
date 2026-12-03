# 39 — A budget for certificate requests, and certificates announced in full

**Status:** Proposed. Closes the `GAP` in design 09 §8.13 ("Residual: fresh
originators", #197). It can be built from this doc once Ben settles §9.

**Scope:** `libs/wayfinder/src/auth/` only (`OgmAuth`): a token bucket in
front of `build_cert_request` (`distribution.rs`), a full-certificate
announcement schedule in `augment_ogm_lazy` (`ogm.rs`), and one rate metric.
`sim/scenarios/red_team.py`'s verdict and `BASELINE` flip with it. **Not
touched:** any wire format (both TVLV records already exist and every receiver
accepts either), the BATMAN engine, `CentralRouter`'s capacity profiles (no new
const generic), the `CertReq`/`CertReply` responder side, and design 27.

## 1. Motivation

A lazy-distribution OGM carries an 8-byte certificate fingerprint where the
full certificate used to be. A member that cannot resolve the fingerprint
answers with a `CertReq` to the frame's link source (`OgmVerdict::NeedCert`,
`CentralRouter`'s `authenticate_inbound` arm). It cannot refuse the OGM on
sight, because the certificate it needs to check the signature is the thing
that is missing. That is also what a genuine newcomer's first OGM looks like.

#194 bounded what one never-answered originator costs: retries back off (5,
10, 20, 40, 80 s), so six `CertReq`s over 155 s, whatever the frame rate. That
bound is **per originator**. An outsider holding no key names a fresh random
originator in every frame, and each one opens its own fetch, up to
`MAX_IN_FLIGHT_CERT_REQUESTS` (16 on a host, 2 on the small board profile).
The red team measured it (design 09 §8.13, `attack_outsider_from_range_names_
fresh_originators`): over contended LoRa the two members sent 71–76 frames in
the flooded minute against 45 in a quiet one, in all 9 in-range runs. The
excess hardly moves with the outsider's rate (75 at 1 Hz, 76 at 20 Hz),
because the table size sets it, not the frame rate. Delivery falls to 73% at
1500 m, where capture alone keeps it at 97%: the members' own requests collide
with their data. A full table also refuses a genuine newcomer's fetch.

#215 (open) stops an abandoned slot from pinning the table forever. It does
not change the cost above.

## 2. Threat model

- **Attacker:** an outsider in radio range with no key, or an insider. It can
  send any number of unsigned lazy OGMs, each naming any originator and
  fingerprint, and can spoof any member as the link source (#165 forces that:
  an open mesh only routes over a neighbour seen working both ways).
- **What it must not get:** member airtime out of proportion to its own,
  beyond what the single-originator case (#194, `HELD`) already allows; or a
  lasting denial of certificate learning once it stops.
- **What it keeps, and design 09 §8.13 already counts:** airtime it spends
  itself (jamming), and a *delay* to fetches while it transmits (§5.3).

## 3. Goals and non-goals

**Goals.**

1. A member's `CertReq` emission is bounded by a fixed budget, whatever
   originators an attacker names. The bound is no looser in the first minute
   than #194's single-originator bound, which the red team holds.
2. A joining node, and a node that renews its certificate, is learned by its
   neighbours without a fetch in the common case, so a tight budget costs
   honest nodes little.
3. Neither change grows `CentralRouter` on the board profile beyond a few
   bytes, and neither adds a const generic.

**Non-goals.**

- Telling an outsider's `NeedCert` from a genuine one. Nothing on the frame
  can (§8).
- Link-layer protection. Design 27's `strict` mode drops an outsider's OGM
  before `OgmAuth` sees it, which closes this for a strict link. It does not
  cover an insider, an open link, or a mesh that has not deployed it, so this
  design is still needed (§8.5).
- An alarm. §7 explains why a metric is enough for now.

## 4. Design

Two parts. Part A bounds the cost. Part B makes the fetch a fallback, so the
bound rarely touches an honest node.

### 4.1 Part A: a token bucket on `CertReq` emission

`OgmAuth` gains one bucket, shared by every `CertReq` it builds:

```rust
/// Most `CertReq`s this node will send back to back.
const CERT_REQ_BURST: u8 = 2;
/// One token returns per this much monotonic time.
const CERT_REQ_REFILL: Duration = Duration::from_secs(30);

struct CertReqBudget {
    tokens: u8,          // 0..=CERT_REQ_BURST, starts full
    last_refill: Duration, // on OgmAuth::now (monotonic)
}
```

`build_cert_request` takes a token only when it is about to write a frame.
The order of checks, top to bottom, is:

1. **Existing fetch for `orig`, still in backoff, or its attempts are
   spent:** return `None`, as today. No token is spent.
2. **New `orig` and the in-flight table is full:** return `None`, as today. No
   token is spent.
3. **Refill** (`tokens += elapsed / CERT_REQ_REFILL`, capped at the burst;
   `last_refill` advances by whole refill periods only, so no time is lost to
   rounding).
4. **No token:** return `None` and count a denial (§7). **Change nothing
   else.** An existing fetch keeps its `attempts` and `next_attempt`, so a
   denied retry is not a spent retry. A new `orig` gets **no** in-flight
   entry, so the attacker's names do not fill the table either.
5. Take the token, then do what the function does today: push the new entry,
   or bump `attempts`/`next_attempt`, and write the body.

Retries and first attempts draw from the same bucket. Splitting them would
let the attacker's admitted fetches (each a first attempt bought with a token)
spend a second budget on their retries.

**What it bounds.** A member sends at most `CERT_REQ_BURST + t /
CERT_REQ_REFILL` requests in any window of length `t`: 4 in the red team's
flooded minute, then 2 a minute. #194's single-originator fetch sends 4 in its
first minute (at 0, 5, 15 and 35 s) and averages 2.3 a minute over its 155 s.
So an attacker naming fresh originators now buys **no more** than one naming a
single originator, and that case is `HELD` (51 member frames against 45 at
worst). That is Goal 1.

The constants are the same on both profiles. They are rates, not table sizes,
so they cost the board nothing extra (the struct is 1 + 16 bytes, or 1 + 4 if
`last_refill` is stored as seconds; the implementer picks, see §10). The one
`build_cert_request` call in `renewal.rs`'s tests sends a single request,
which is inside the burst.

**Clock.** The bucket runs on `OgmAuth::now`, the monotonic clock, like the
backoff. A node with no wall clock refills exactly as a host does (design 20
§3(b)).

### 4.2 Part B: announce a certificate in full

With lazy distribution on, `augment_ogm_lazy` writes `TvlvType::Cert` (the
full 156-byte certificate) instead of `TvlvType::CertFp` on:

- **the first `CERT_ANNOUNCE_COUNT` = 3 OGMs after the certificate in force
  changes:** when `OgmAuth` is built (boot, or a `SetAuth`), and when a renewal
  installs a new certificate (`renewal.rs`, where `self.cert = installed`);
- **every `CERT_BEACON_EVERY` = 16th OGM after that.**

The signed message is unchanged: it always covers the full certificate bytes,
whichever record carries it (`augment_ogm_with_cert_record`). The receiver
already takes either record (`verify_ogm` checks for `TvlvType::Cert` first),
and a verified full-certificate OGM is cached through `cache_neighbor` like a
`CertReply`. **No wire change, no version bump, and no flag day.** A node
running this talks to one that does not.

State: two `u8` counters on `OgmAuth` (`announce_remaining`,
`ogms_since_beacon`). Three is a count of Trickle emissions, so a lost OGM on
LoRa does not lose the announcement. The full-certificate OGM is the shape a
non-lazy mesh sends on every emission today, so it already fits every link's
MTU and the board's `tx_buf`. The tests in §6 pin that.

**Why this makes Part A cheap.** A newcomer's first three OGMs carry its
certificate, so its neighbours learn it without asking. The newcomer, which
holds nobody's certificate, also learns theirs from *their* next beacon, or by
fetching. Every `CertReq` it sends also hands its own certificate to the
member it asks, since `verify_cert_request` caches the requester. A renewed
node is learned from its announcement in the same way. The fetch is then
needed only by a node that missed all three announcements, for example one
that moved into range later. The beacon bounds even that case to 16 OGM
intervals while an attacker holds the bucket empty.

**Cost.** On LoRa the beacon adds 148 bytes to one OGM in 16, about 9 bytes
per OGM on average, against the 148 bytes per OGM that lazy distribution
saves. The three-OGM announcement is a one-off per boot or renewal.

## 5. Correctness and edge cases

### 5.1 The bound holds whatever the attacker names

The bucket is consulted once per frame actually built (step 5), and nothing
else builds a `CertReq`. Steps 1, 2 and 4 return before any state changes, so
an attacker cannot spend a token without a frame going out, and cannot make a
frame go out without a token. Naming a known member's MAC with a random
fingerprint goes through the same bucket, so it gains nothing.

### 5.2 A denied fetch is delayed, never lost

A denied retry keeps its place (step 4). Its originator's next `NeedCert`,
which a live OGM stream raises every emission, tries again once a token
returns. A denied new originator simply has no entry yet. #215 (open) abandons
an entry at `next_attempt` plus the backoffs it has left, and a denied retry
does not move `next_attempt`, so a fetch starved long enough is abandoned on
schedule. That is safe: its originator's next `NeedCert` opens a fresh fetch,
which needs a token like any other. A starved fetch therefore loses its place,
but not its originator. Test 2 pins the "not spent" half on its own, and if
#215 lands first, one more test pins the re-admission.

### 5.3 What the attacker still gets

While it transmits faster than one fresh name per `CERT_REQ_REFILL`, an
attacker takes almost every token, so a member's fetches for honest nodes
are delayed. Part B is what limits the damage:

| Honest case | Learned how, under attack |
|---|---|
| Newcomer, in range at boot | Its 3-OGM announcement. No fetch. |
| Newcomer learning the mesh | Members' beacons (≤ 16 OGM intervals), or a fetch that wins a token; the members learn the newcomer from its own `CertReq`s in any case. |
| Renewed member | Its 3-OGM announcement. No fetch. |
| Node that moves into range later | Beacon, ≤ 16 OGM intervals. |

Nothing persists past the attack: the bucket is full again within
`CERT_REQ_BURST × CERT_REQ_REFILL` = 60 s of quiet.

### 5.4 Cold start

In a mesh that boots all at once, every node needs every other node's
certificate. With Part B each node announces itself, so no fetches are needed
as long as each neighbour hears one of three OGMs. Without Part B, a 30-node
cold mesh needs about 15 fetches per node (one per pair, since a `CertReq`
carries the requester's certificate), which this bucket stretches to about
6.5 minutes. That is why Part A should not ship without Part B (§9, decision 1).

### 5.5 Edges

- **`lazy_cert_distribution` off:** every OGM already carries the full
  certificate. Part B does nothing, and Part A never fires, because there is no
  `NeedCert`.
- **Runtime flip to lazy** (`apply_runtime_lazy_cert_distribution`): the
  counters were last reset at the last certificate change, so the first lazy
  OGMs may be fingerprints. That is harmless, because the mesh heard the full
  certificate on every OGM until now. No reset is needed.
- **Counter overflow:** `ogms_since_beacon` wraps modulo 16 and
  `announce_remaining` saturates at 0. Both are `u8`.
- **Bucket on a clock that jumps:** `now` is monotonic, so it never goes
  backwards. A large forward jump refills to the burst cap, never above it.

## 6. Tests (red first)

In `auth/distribution.rs`'s test module, on a virtual clock:

1. **Fresh names are bounded:** 1000 `build_cert_request` calls with distinct
   originators at 20 Hz for 60 s produce at most 4 frames, and the in-flight
   table holds at most 4 entries.
2. **A denied retry is not spent:** with the bucket empty, a due retry returns
   `None` and its `attempts` is unchanged. After one `CERT_REQ_REFILL` it
   sends, with `attempts + 1`.
3. **A denial leaves no entry:** with the bucket empty, a new originator does
   not appear in `in_flight_cert_requests_occupancy`.
4. **A full table spends no token:** with the table full and the bucket full,
   a new originator returns `None` and the next allowed request still finds the
   bucket full.
5. **Refill is exact and capped:** after `3 × CERT_REQ_REFILL` of silence there
   are 2 tokens, not 3. After `1.5 × CERT_REQ_REFILL` from empty there is 1
   token, and the half period carries over to the next.

In `auth/ogm.rs`:

6. **Announce, then beacon:** a fresh `OgmAuth` with lazy on emits `Cert` on
   OGMs 1–3, `CertFp` on 4–18 and `Cert` on 19, then every 16th.
7. **Renewal re-arms the announcement:** after a renewal installs, the next 3
   OGMs carry the *new* certificate in full.
8. **The announcement verifies and caches without a fetch:** a peer receiving
   announcement OGM 1 returns `Verified` and then resolves OGM 4's fingerprint
   from its cache.

In `libs/wayfinder-test` (integration, an out-of-lane test file):

9. **Relays carry it:** on a three-node line A–B–C with lazy on, C verifies
   A's OGMs and B and C send zero `CertReq`s. That pins that the record
   survives a re-flood.
10. **It fits the board:** the same as 9 on the small capacity profile.

Red team: `attack_outsider_from_range_names_fresh_originators` flips `GAP` →
`HELD` only if all 9 in-range runs fall under the quarter-over bound, with
`BASELINE` and design 09 §8.13 updated in the same PR. If any run does not,
the verdict stays `GAP` and the PR says by how much.

## 7. Observability

- **`cert_req_budget_denied_rate`:** a `RateEstimator` on `OgmAuth`, beside
  the existing `cert_req_tx_rate`, ticked at step 4. It is surfaced wherever
  `cert_req_tx_rate` already is, through the `add-metric` path. A sustained
  non-zero rate means someone is naming originators faster than the mesh can
  learn them, and it is the input #10 (learned attack detection) wants.
- **No alarm yet.** One node cannot tell a flood of fresh names from a large
  cold start, and an alarm that fires on every cold mesh would be noise. If
  the metric proves clean in the sim, an alarm can be raised on it later
  (`AlarmKind` is in `wayfinder-alarm`, outside this lane).
- **Logs:** a denial is `trace!(?orig, "drop: cert request budget spent")`.
  It is reachable by remote input, so it is never `debug!` or louder.

## 8. Alternatives considered

1. **A bucket per link.** This keeps a LoRa attacker from delaying a fetch
   learned over UDP. But `OgmAuth` has no idea of an interface, the board would
   pay per link, and an attacker present on every medium gains the sum. Design
   27's `strict` mode is the per-link isolation, and it is the stronger tool.
   Rejected.
2. **Charge the fetch to a neighbour seen working both ways (#165).** The
   outsider spoofs a member as the link source, and that member *is* seen both
   ways, so this filters nothing. Rejected.
3. **Size the bucket per capacity profile.** The cost being bounded is
   airtime, which is a property of the medium, not of the node's RAM, and a
   per-profile constant would mean a new const generic for no gain. Rejected.
4. **Exempt originators already in the neighbour cache** (so a renewal is never
   starved). An attacker names every cached member with a random fingerprint
   and gets one per-originator bound per cached member: up to 64 on a host.
   Part B's announcement solves the renewal case without the hole. Rejected.
5. **Rely on design 27 alone.** It does not cover insiders or open links, and
   it is not built yet. Complementary, not a replacement.
6. **Require a name to be seen twice before fetching.** A fresh-per-frame
   attacker never repeats, but one that cycles a few names does, and a bounded
   "seen once" table is itself evictable by the flood, which then starves the
   genuine candidate. That adds complexity and still needs a bucket. Rejected.
7. **Let an intermediate holder answer** (design 01, open decision 1). This
   shortens a fetch but does not reduce how many requests a member sends.
   Orthogonal.

## 9. Decisions for Ben

1. **Ship A and B together (recommended), or A alone.** A alone closes the
   gap, but stretches a cold start (§5.4) and starves renewals during an
   attack (§5.3). B alone does not bound anything. Recommendation: one PR with
   both, since B is about 30 lines and A's tests are meaningless without it.
2. **Bucket constants.** The recommendation is a burst of 2 with a refill of
   30 s, chosen to match #194's held single-originator cost (§4.1). A burst of
   4 with a 15 s refill halves the fallback-fetch latency and roughly doubles
   the attacker's first-minute take, which likely fails the red team's
   quarter-over bound.
3. **Beacon period.** The recommendation is every 16th OGM (about 9 bytes per
   OGM on LoRa). The alternative is no beacon at all: the fallback is then only
   the fetch, and under attack a late-arriving node waits for the attack to end.

## 10. Implementation notes

- `last_refill` can be a `Duration` (16 bytes) or whole seconds in a `u32`.
  Use whichever keeps `capacity_tests.rs`'s pinned router size unchanged, or
  update the pin in the same PR and say so.
- If #215 is merged first, rebase onto it. The two touch the same function
  (`build_cert_request`) and `reclaim_bookkeeping`, but not the same branch of
  either. §5.2 covers how they interact.

## 11. Key file map

| File | What changes |
|------|--------------|
| `libs/wayfinder/src/auth/distribution.rs` | `build_cert_request`: steps 3–5 of §4.1. Tests 1–5. |
| `libs/wayfinder/src/auth/mod.rs` | `CERT_REQ_BURST`, `CERT_REQ_REFILL`, `CERT_ANNOUNCE_COUNT`, `CERT_BEACON_EVERY`; the `CertReqBudget` and the two counters on `OgmAuth`; their init in the constructor; `cert_req_budget_denied_rate` beside `cert_req_tx_rate` (around line 815). |
| `libs/wayfinder/src/auth/ogm.rs` | `augment_ogm_lazy` picks the record per §4.2. Tests 6–8. |
| `libs/wayfinder/src/auth/renewal.rs` | Re-arm `announce_remaining` where a renewal installs (`self.cert = installed`). |
| `libs/wayfinder-test/src/integration_tests.rs` | Tests 9–10 (out of lane: needs Ben's sign-off on the file). |
| `libs/wayfinder/src/capacity_tests.rs` | The board profile's pinned size, if it moves. |
| `sim/scenarios/red_team.py`, `sim/tests/test_red_team.py`, `docs/design/implemented/09-mesh-auth-gaps.md` §8.13 | Verdict, `BASELINE` and write-up, per §6. |
| the metric path (`add-metric`) | `cert_req_budget_denied_rate`, alongside `cert_req_tx_rate`. |
