# 39 — A budget for certificate requests, and certificates announced in full

**Status:** Implemented. Closes the `GAP` in design 09 §8.13 ("Residual:
fresh originators", #197). Accepted by merging #218 with §9's three
recommendations (Ben, wf-208, 2026-12-20): A and B ship together, a burst of 2
refilled every 30 s, and a beacon on every 8th OGM. One change from §4.2,
made in the implementation: the announce-and-beacon counters are kept **per
interface** (16 B on every profile, not 2), because each interface runs its
own Trickle timer and two on the same timing emit alternately, so one shared
count would put every beacon on the same link. A full-certificate record that
does not fit the link's buffer falls back to the fingerprint and stays owed,
rather than suppressing the OGM. §4.3 was added later, for wf-22cc.

**§4.2's announcements and §4.3 are superseded** (wf-xz06, 2027-01-01): they
govern a node that sends fingerprints by choice, and lazy distribution is
removed, so no node does. §4.1's budget still meters every `CertReq`. The code
that implemented them (`augment_ogm_lazy` and its schedule) was removed in
wf-o9pd, so the names below are history.

**Scope:** `libs/wayfinder/src/auth/` only (`OgmAuth`): a token bucket in
front of `build_cert_request` (`distribution.rs`), a full-certificate
announcement schedule in `augment_ogm_lazy` (`ogm.rs`), and one rate metric.
`sim/scenarios/red_team.py`'s verdict and `BASELINE` flip with it. It grows the board router by 72 B (§4.1, "State"). **Not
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

#215 (open, a prerequisite of this design) stops an abandoned slot from
pinning the table forever: an entry nothing prompts again is freed 155 s after
its request. It does not change the cost above.

## 2. Threat model

- **Attacker:** an outsider in radio range with no key, or an insider. It can
  send any number of unsigned lazy OGMs, each naming any originator and
  fingerprint, and can spoof any member as the link source (#165 forces that:
  an open mesh only routes over a neighbour seen working both ways).
- **What it must not get:** member airtime out of proportion to its own,
  beyond what the single-originator case (#194, `HELD`) already allows; or a
  lasting denial of certificate learning once it stops.
- **What it keeps, and design 09 §8.13 already counts:** airtime it spends
  itself (jamming), and a *delay* to fetches while it transmits (§5.4).

## 3. Goals and non-goals

**Goals.**

1. A member's `CertReq` emission is bounded by a fixed budget, whatever
   originators an attacker names. The bound is no looser in the first minute
   than #194's single-originator bound, which the red team holds.
2. A joining node, and a node that renews its certificate, is learned by its
   neighbours without a fetch in the common case, so a tight budget costs
   honest nodes little.
3. Neither change adds a const generic, and together they grow `CentralRouter`
   on the board profile by 72 B (§4.1), recorded in the size pin.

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
    tokens: u8,       // 0..=CERT_REQ_BURST, starts full
    last_refill: u32, // whole seconds of OgmAuth::now (monotonic)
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
   entry, so a *denied* name takes no slot. An *admitted* one does, and what
   that costs depends on the table's size (see "The table" below).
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

The constants are the same on both profiles. They are rates, not table sizes
(§8.3). The one `build_cert_request` call in `renewal.rs`'s tests sends a
single request, which is inside the burst.

**The table.** Each admitted name holds an in-flight slot until #215 frees it,
155 s after its request, and a 20 Hz attacker wins every token as it returns.
How many slots that holds at once decides who the table serves:

| Profile | `in_flight_cert_requests` | Attacker's entries at once | Honest fetches during the attack |
|---|---|---|---|
| Host | 16 | ≤ 2 + 2/min × 155 s ≈ 7 | Admitted when they win a token; the table has room |
| nRF52840, ESP32 | 4 | 4 within the first minute (burst 2, then 2 a minute) | None: the table stays full |
| STM32F411, WL55 | 2 | 2, at once (the burst) | None: the table stays full |

So on a board the bucket is not what limits the attacker: the table is, and
step 2 refuses every honest fetch for as long as the attack lasts. When a slot
frees, step 2 has refused every call meanwhile without spending a token, so the
bucket is full and the attacker's next frame takes the slot again. **On a board
under this attack, the fetch path is closed and Part B is the only way a
certificate is learned.** That is no worse than `main` with #215, where the
table is also full for the whole attack; what changes is that the member's
airtime is bounded. Once the attack stops, every attacker entry is freed within
155 s and the fetch path reopens (test 4b).

**State and size.** The bucket is stored as `tokens: u8` and `last_refill:
u32` whole seconds of the monotonic clock: a 30 s refill needs no finer
resolution, and a `u32` of seconds lasts 136 years of uptime. Part B's two
`u8` counters (§4.2) sit beside `tokens`, so the bucket and counters together
take 8 B. The denial metric (§7) is a `RateEstimator`, 48 B on the host. The
board router grows by 72 B (8 + 48, plus 16 for the per-interface counters the Status line records), so `embedded_router_size_is_pinned`
(`capacity_tests.rs`) moves: the implementation PR raises its bound by the
measured growth and adds the line to the pin's comment, as every earlier
growth did. A `Duration` for `last_refill` would cost 8 B more for nothing.

**Clock.** The bucket runs on `OgmAuth::now`, the monotonic clock, like the
backoff. A node with no wall clock refills exactly as a host does (design 20
§3(b)).

### 4.2 Part B: announce a certificate in full

With lazy distribution on, `augment_ogm_lazy` writes `TvlvType::Cert` (the
full 156-byte certificate) instead of `TvlvType::CertFp` on:

- **the first `CERT_ANNOUNCE_COUNT` = 3 OGMs after the certificate in force
  changes:** when `OgmAuth` is built (boot, or a `SetAuth`), and when a renewal
  installs a new certificate (`renewal.rs`, where `self.cert = installed`);
- **every `CERT_BEACON_EVERY` = 8th OGM after that** (§9, decision 3).
- **every OGM while this node's own key cache is full** (added for wf-22cc,
  §4.3);
- **the next `CERT_BEACON_EVERY` = 8 OGMs after it accepts a `CertReq`** (added
  for wf-22cc, §4.3).

The signed message is unchanged: it always covers the full certificate bytes,
whichever record carries it (`augment_ogm_with_cert_record`). The receiver
already takes either record (`verify_ogm` checks for `TvlvType::Cert` first),
and a verified full-certificate OGM is cached through `cache_neighbor` like a
`CertReply`. **No wire change, no version bump, and no flag day.** A node
running this talks to one that does not.

State: two `u8` counters on `OgmAuth` (`announce_remaining`,
`ogms_since_beacon`). Both count emissions that actually went out (§10).

The three announcements are not independent tries. A node boots or renews at
`i_min`, 1 s by default, so its first three OGMs fall within about 7 s
(Trickle intervals of 1, 2 and 4 s). A burst of loss or an attacker holding
the air in that window takes all three. A neighbour that misses them falls
back to the beacon, one beacon period per attempt (§5.3), or to a fetch inside
the budget. The full-certificate OGM is the shape a
non-lazy mesh sends on every emission today, so it already fits every link's
MTU and the board's `tx_buf`. The tests in §6 pin that.

**What this buys, and what it does not.** A newcomer's or a renewed node's
first three OGMs carry its certificate, so its neighbours learn it without
asking. Every `CertReq` a node sends also hands its own certificate to the
member it asks, since `verify_cert_request` caches the requester. The other
direction is slower: a node that holds nobody's certificate (a newcomer, or
the far more common case, a node that **rebooted** into a running mesh) learns
the mesh's certificates from their beacons or by fetching within the budget.
§5.3 gives that cost in seconds, with and without an attacker. It is the
price this design charges honest nodes, and §9's decisions 2 and 3 are the
choice of how much.

**Cost.** On LoRa the beacon adds 148 bytes to one OGM in 8, about 18.5 bytes
per OGM on average, against the 148 bytes per OGM that lazy distribution
saves (it keeps 87% of the saving). The three-OGM announcement is a one-off
per boot or renewal.

**Rejected: re-arm a member's announcement when it first caches a certificate
it did not hold.** The trigger needs a verified certificate, so an outsider
cannot pull it, and for a *new* node it would cut the time to learn the mesh
to a few OGMs. It does not fire for the common case, a reboot: the rebooted
node keeps its certificate, and its neighbours still hold it in their
neighbour cache (`cache_neighbor` in `pairwise.rs` keeps an entry until it
expires or is evicted), so nobody caches anything new except the rebooted
node, and its re-arming its own announcement teaches it nothing. Where the
trigger does fire, it also fires on cache churn: a board whose neighbour cache
is smaller than the mesh re-learns an evicted member on every one of its
beacons, and each re-learn would re-arm an announcement. Bounding that needs a
per-period limit, at which point it is an early beacon at most once per
period. A shorter beacon period buys the same for the reboot case too, with no
new trigger, so decision 3 is where this cost is set.

### 4.3 More members than key slots (added for wf-22cc)

The schedule above assumes that a node which has heard a certificate keeps it.
A board does not: it has 16 key slots (8 on an STM32), and once the mesh has
more members than that, certificates displace each other. A node without an
originator's certificate cannot verify its fingerprint OGMs, so it drops them
**and does not pass them on**. Everybody behind it then loses the route as
well, until a full certificate happens to get through: one OGM in 8, or a
fetch within the budget. Each of those can be lost to a collision.

So a node sends its certificate in full:

- **While its own cache is full.** The mesh then has at least as many other
  members as slots, so its neighbours are probably displacing it too. (At
  exactly that number nothing is displaced yet, and the airtime buys nothing.)
  This needs no new state and no message. In a mesh of boards it amounts to turning lazy
  distribution off, which is the point: there is no room for what it relies on.
- **For 8 OGMs after it accepts a `CertReq`.** This covers the node the first
  rule misses, one with room for everybody among nodes without: a Linux
  gateway among boards. The `CertReply` helps only the member that asked.

Neither is enough alone. Simulated with 30 radios for 60 s, delivery from all
radios to one common radio, mean and worst run:

| slots | rule | seeds | delivery | runs under 90% | bytes sent |
|---|---|---|---|---|---|
| 16 everywhere | neither | 75 | 94.8% (8.1%) | 11 | 1 |
| 16 everywhere | both | 75 | 100.0% (99.4%) | 0 | × 1.66 |
| 8 everywhere | neither | 40 | 90.8% (21.9%) | 10 | 1 |
| 8 everywhere | both | 40 | 99.4% (88.8%) | 1 | × 2.20 |
| 8 everywhere | full certificates | 40 | 99.4% (92.1%) | 0 | × 2.20 |
| 16, the common radio 64 | neither | 40 | 96.3% (70.5%) | 6 | 1 |
| 16, the common radio 64 | full cache only | 40 | **87.0% (14.9%)** | 13 | × 1.59 |
| 16, the common radio 64 | both | 40 | 99.8% (94.9%) | 0 | × 1.63 |
| 64 everywhere (fits) | neither | 20 | 98.6% (78.6%) | 1 | 1 |
| 64 everywhere (fits) | both | 20 | 100.0% (99.8%) | 0 | × 1.13 |

The full-cache rule alone is *worse* than nothing for the large node, because
the boards' full certificates push its certificate out. In the worst run (seed
31) 4 of the 29 boards hold it on average, against 16 with neither rule, and 21
have no route to it. With both rules only 8 hold it at a time, but every board
has a route, since its adverts bring the certificate along.

**A request is also needed where everybody fits.** One run with 64 slots (seed
59) delivers 78.6% with nothing displaced: through the whole outage 14 of the
29 radios did not hold the common radio's certificate and 20 had no route to it. Rule 2 brings
that run to 99.9%.

**More neighbours in use than slots.** Every slot is then held
(`hold_key`), and new certificates are refused rather than displacing one.
24 radios, all in range, 8 seeds, the same traffic:

| slots | neither | both | full certificates |
|---|---|---|---|
| 8 everywhere | 91.3% (69.9%) | 97.2% (85.2%) | 96.8% (93.3%) |
| 8, the common radio 64 | 96.7% (80.4%) | 100.0% (99.9%) | 98.3% (89.6%) |

Each run refuses thousands of certificates, and both rules together deliver as
much as full certificates do. An advert with the certificate in it is verified
and passed on even when the key is refused.

**One small board among nodes with room is not covered.** The others' caches
never fill, so they send fingerprints, and one board's request budget is too
small to keep all of them on full certificates. With 8 slots among 23 radios
that have 64, the board has no route to some radio for 20 s or more in 10 of 20
runs (7 with neither rule, none with full certificates). In a mesh with such a
board, leave lazy distribution off. wf-mxdr has the numbers.

**The outages left are routing loops**, not lost certificates: one run in 50 on
a dense layout, and two in 50 with full certificates. They are wf-f4yk.

Full certificates everywhere, the default, send × 1.69 with 16 slots. Where the mesh fits, the
extra 13% is measured over the first minutes after boot, when most requests are
made, so it should fall later; that was not measured. Not simulated: LoRa,
moving radios and the boards' smaller request tables.

**What a member or an outsider can force.** Filling a node's cache takes a
certificate per slot. Making it owe 8 full OGMs takes a request that proves
possession and passes the per-requester rate limit; an outsider can replay a
recorded one. The window is 2 s (`CERT_REQ_RATE_LIMIT`), so one recording is
enough to keep a node on full certificates for good. Either way the node sends
at most what it sends with lazy distribution off, which is the default.

**This amends the rejection in §4.2.** That paragraph turned down re-arming on
*first caching* a member because cache churn would trigger it. The two rules
here do respond to churn, on purpose: a mesh whose caches churn is the one
where fingerprints fail. Meshes that fit their caches still save most of the airtime.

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
returns. A denied new originator simply has no entry yet. #215 abandons an
entry at `next_attempt` plus the backoffs it has left, and a denied retry does
not move `next_attempt`, so a fetch starved long enough is abandoned on
schedule. That is safe: its originator's next `NeedCert` opens a fresh fetch,
which needs a token like any other. A starved fetch therefore loses its place,
but not its originator. Test 2 pins the "not spent" half and test 2b the
re-admission.

### 5.3 What honest nodes pay: a node rejoining a mesh of 30

The common case is one node rebooting into a running mesh of N = 30. Its
neighbours still hold its certificate, so the mesh learns it at once. It must
learn 29 certificates, all arriving as fingerprints, and until it holds an
originator's certificate it cannot verify that originator's OGMs, so it has
**no route to it**. Today it fetches all 29 at once, limited only by the
in-flight table (seconds). Under this design:

- **By fetch alone,** the budget gives `2 + t / 30 s` certificates by time
  `t`: about 14 minutes for 29.
- **By beacon alone,** each member's beacon reaches it once per beacon period
  `P = CERT_BEACON_EVERY × i_max` (assuming the mesh stays at `i_max`; a
  Trickle reset only shortens it). The last of 29 arrives after about one
  period. Beacons are flooded, so this covers members beyond one hop.
- **Both together,** with no attacker: the time `t` at which the beacons not
  yet heard, `29 (1 − t/P)`, equal the fetches the budget has paid for,
  `2 + t/30`.

| Rejoin, N = 30 | Beacon every 8th (recommended) | Every 16th | No beacon |
|---|---|---|---|
| Default Trickle (`i_max` 32 s), no attacker | P = 4.3 min; all learned ≈ 3 min | P = 8.5 min; ≈ 5 min | ≈ 14 min (fetch only) |
| LoRa schedule (`i_max` 60 s), no attacker | P = 8 min; ≈ 5 min | P = 16 min; ≈ 7 min | ≈ 14 min |
| Default Trickle, attacker holding the budget | ≈ 0.9 P = 3.7 min per originator; ≈ 5 P = 21 min for all 29 | ≈ 7.5 min; ≈ 43 min | Never, until the attack ends |
| LoRa schedule, attacker holding the budget | ≈ 7 min per originator; ≈ 40 min for all 29 | ≈ 14 min; ≈ 80 min | Never, until the attack ends |

The attacker rows assume the fetch path is closed (it is on a board, §4.1,
and nearly so on a host) and the 27% loss the red team measured at 1500 m
(design 09 §8.13: delivery 73%), independent per beacon. A beacon is then
heard with probability 0.73, so one originator takes on average `P/2 +
P × 0.27/0.73 ≈ 0.87 P`, and all 29 are heard with 95% confidence after `k`
periods where `29 × 0.27^k ≤ 0.05`, so `k ≈ 5`. **"One beacon period" is the
wait per attempt, not a bound**: under loss it is a geometric number of them.

For comparison, the same rejoin under attack on `main` (with #215): a board's
table is full for the attack, so it learns nothing either; a host fetches
through its 16 slots as they free, at the cost the red team measured.

### 5.4 Other honest cases under attack

While it transmits faster than one fresh name per `CERT_REQ_REFILL`, an
attacker takes almost every token (and on a board, every slot):

| Honest case | Learned how, under attack |
|---|---|
| Newcomer or renewed member, by its neighbours | Its 3-OGM announcement, if one of the three is heard (they fall within about 7 s, §4.2). Otherwise as the next row. |
| A neighbour that missed all three announcements, or a node that moves into range later | The beacon: one period per attempt, ≈ 0.87 P on average at 27% loss (§5.3). |
| Newcomer or rebooted node learning the mesh | §5.3. The members learn *it* from its announcement or from any `CertReq` it gets out. |

Nothing persists past the attack: with #215 every attacker entry is freed
within 155 s, and the bucket is full again within `CERT_REQ_BURST ×
CERT_REQ_REFILL` = 60 s of quiet.

### 5.5 Cold start

In a mesh that boots all at once, every node needs every other node's
certificate. With Part B each node announces itself, so no fetches are needed
as long as each neighbour hears one of three OGMs. Without Part B, a 30-node
cold mesh needs about 15 fetches per node (one per pair, since a `CertReq`
carries the requester's certificate), which this bucket stretches to about
6.5 minutes. That is why Part A should not ship without Part B (§9, decision 1).

### 5.6 Edges

- **`lazy_cert_distribution` off:** every OGM already carries the full
  certificate. Part B does nothing, and Part A never fires, because there is no
  `NeedCert`.
- **Runtime flip to lazy** (`apply_runtime_lazy_cert_distribution`): the
  counters were last reset at the last certificate change, so the first lazy
  OGMs may be fingerprints. That is harmless, because the mesh heard the full
  certificate on every OGM until now. No reset is needed.
- **Counter overflow:** `ogms_since_beacon` wraps modulo 8 and
  `announce_remaining` saturates at 0. Both are `u8`.
- **Bucket on a clock that jumps:** `now` is monotonic, so it never goes
  backwards. A large forward jump refills to the burst cap, never above it.

## 6. Tests (red first)

In `auth/distribution.rs`'s test module, on a virtual clock:

1. **Fresh names are bounded (host profile, 16 slots):** 1200
   `build_cert_request` calls with distinct originators at 20 Hz for 60 s
   produce at most 4 frames, and the in-flight table holds at most 4 entries.
1b. **Fresh names on the small profile (2 slots):** the same calls, kept
   up for 400 s, produce exactly 2 frames at t = 0 and the table is full
   after them. No further frame goes out before t = 155 s (step 2 refuses
   each call without spending a token). From then on #215 frees the two
   entries, the bucket is full, and the attacker takes both slots again:
   at most 2 frames in any 155 s window, which is §4.1's "the attacker's
   next frame takes the slot again".
2. **A denied retry is not spent:** with the bucket empty, a due retry returns
   `None` and its `attempts` is unchanged. After one `CERT_REQ_REFILL` it
   sends, with `attempts + 1`.
2b. **A starved fetch is abandoned and re-admitted (#215):** a fetch whose
   retries are denied past its abandonment instant is gone from
   `in_flight_cert_requests_occupancy`, and its originator's next `NeedCert`
   with a token in the bucket opens a fresh entry at `attempts = 1`.
3. **A denial leaves no entry:** with the bucket empty, a new originator does
   not appear in `in_flight_cert_requests_occupancy`.
4. **A full table spends no token:** with the table full and the bucket full,
   a new originator returns `None` and the next allowed request still finds the
   bucket full.
4b. **The fetch path reopens after the attack (small profile, no wall
   clock):** after test 1b's flood stops, a genuine newcomer's `NeedCert`
   within 155 s + one refill produces a `CertReq`.
5. **Refill is exact and capped:** after `3 × CERT_REQ_REFILL` of silence there
   are 2 tokens, not 3. After `1.5 × CERT_REQ_REFILL` from empty there is 1
   token, and the half period carries over to the next.

In `auth/ogm.rs`:

6. **Announce, then beacon:** a fresh `OgmAuth` with lazy on emits `Cert` on
   OGMs 1–3, `CertFp` on 4–10 and `Cert` on 11, then every 8th.
6b. **A suppressed emission is not counted:** an augmentation that returns
   `None` leaves `announce_remaining` and `ogms_since_beacon` unchanged.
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

**Decided** (Ben, wf-208, 2026-12-20): accepted as recommended. 1: A and B in
one PR. 2: a burst of 2, refilled every 30 s. 3: a beacon on every 8th OGM.
The options as they were put follow.

1. **Ship A and B together (recommended), or A alone.** A alone closes the
   gap, but stretches a cold start (§5.5) and starves renewals during an
   attack (§5.4). B alone does not bound anything. Recommendation: one PR with
   both, since B is about 30 lines and A's tests are meaningless without it.
2. **Bucket constants.** The recommendation is a burst of 2 with a refill of
   30 s, chosen to match #194's held single-originator cost (§4.1). With the
   recommended beacon, a node rebooting into a 30-node mesh with no attacker
   then learns every certificate in about 3 minutes on the default Trickle
   and 5 on the LoRa schedule (§5.3), against seconds today. A burst of 4
   with a 15 s refill cuts that to about 2.3 and 3.3 minutes, but doubles the
   attacker's first-minute take (8 requests against #194's 4), which fails
   the red team's quarter-over bound. Under attack the bucket hardly matters:
   the attacker holds it empty either way.
3. **Beacon period.** The recommendation is every **8th** OGM: about 18.5
   bytes per OGM on LoRa, keeping 87% of lazy distribution's saving. The
   rejoin above takes about 3 min (default) / 5 min (LoRa) with no attacker
   and about 21 / 40 minutes for all 29 certificates under the measured
   attack. Every 16th halves the overhead (9 bytes per OGM) and takes about
   5 / 7 minutes, and 43 / 80 under attack. No beacon takes about 14 minutes
   with no attacker, and under attack a rebooted node never learns the mesh
   until the attack ends (on a board, where the table is full, that is
   literal). Any period is a straight trade of LoRa bytes for rejoin time;
   every 4th (37 bytes per OGM, 75% of the saving kept) roughly halves the 8th's
   times again.

## 10. Implementation notes

- **Branch from a `main` that has #215.** The two touch the same function
  (`build_cert_request`) and `reclaim_bookkeeping`; §4.1 ("The table") and
  §5.2 rely on #215's abandonment.
- `announce_remaining` and `ogms_since_beacon` advance only for an emission
  whose augmentation succeeded. The `None` path in `CentralRouter::poll`
  suppresses the OGM, and counting it would spend an announcement that never
  went out (test 6b).
- Raise `embedded_router_size_is_pinned`'s bound by the measured growth (72 B,
  §4.1) and add the line to its comment.

## 11. Key file map

| File | What changes |
|------|--------------|
| `libs/wayfinder/src/auth/distribution.rs` | `build_cert_request`: steps 3–5 of §4.1. Tests 1–5. |
| `libs/wayfinder/src/auth/mod.rs` | `CERT_REQ_BURST`, `CERT_REQ_REFILL`, `CERT_ANNOUNCE_COUNT`, `CERT_BEACON_EVERY`; the `CertReqBudget` and the two counters on `OgmAuth`; their init in the constructor; `cert_req_budget_denied_rate` beside `cert_req_tx_rate` (around line 815). |
| `libs/wayfinder/src/auth/ogm.rs` | `augment_ogm_lazy` picks the record per §4.2. Tests 6–8. |
| `libs/wayfinder/src/auth/renewal.rs` | Re-arm `announce_remaining` where a renewal installs (`self.cert = installed`). |
| `libs/wayfinder-test/src/integration_tests.rs` | Tests 9–10 (out of lane: needs Ben's sign-off on the file). |
| `libs/wayfinder/src/capacity_tests.rs` | The board profile's pinned size, raised by 72 B (§4.1). |
| `sim/scenarios/red_team.py`, `sim/tests/test_red_team.py`, `docs/design/implemented/09-mesh-auth-gaps.md` §8.13 | Verdict, `BASELINE` and write-up, per §6. |
| the metric path (`add-metric`) | `cert_req_budget_denied_rate`, alongside `cert_req_tx_rate`. |
