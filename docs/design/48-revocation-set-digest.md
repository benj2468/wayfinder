# 48 — A member that missed the revocation flood learns it from its neighbours

**Status:** Superseded by design 68 (#598), which fixes #296 with a hash in two
unused header bytes. Not built.

**Superseded by design 68:** the 14 B digest becomes a 15-bit hash in two unused
header bytes, and it also decides the first sends of a new record, not only the
repair. The problem (§1) and the definition of a live record (§3.1) still hold.

Amends design 03's steady state. Design 03 repairs a node that *restarted*
(§3.1 persistence, §3.7 peer catch-up and §3.4 CA-pull, all triggered at boot).
This doc repairs a node that *stayed up* and missed the flood anyway.

**Scope:**
- `libs/batman/src/wire.rs`: one new OGM-tail TVLV, `TvlvType::RevDigest =
  0x85`, and a **behaviour change**: `stamped_len`/`stamp_prev_sender` drop it
  from a re-flood the way they already drop the previous hop's `PrevSender`
  (§3.5). That half is the routing-engineer's to build and test.
- `libs/batman/fuzz`: `RevDigest` joins `find_tvlv`'s type list.
- `libs/wayfinder/src/auth/`: compute and attach this node's digest
  (`ogm.rs`), compare a neighbour's (`revocation.rs`), keep the per-neighbour
  backoff (`mod.rs`), and re-offer held records on that neighbour's interface
  (`revocation_list.rs`).
- `libs/wayfinder/src/lib.rs`: pass the link sender and the interface index
  into the comparison. Nothing else.

**Not touched:** `RevocationRecord`, the signed message of an OGM, the
`Revoke` TVLV, `REVOKE_FLOOD_BUDGET`, `LinkT`/`FrameIo`, any driver shell or
board crate. No new packet type, no new config field, nothing persisted.

**Depends on** design 45 §3.2 (the per-interface `crossed` mask, Part 1 PR 3).
§3.3 says what to do if this is built first.

## 1. Problem

A revocation reaches the mesh as a burst. Each member that ingests it
re-advertises it on its next `REVOKE_FLOOD_BUDGET` (6) OGMs
(`libs/wayfinder/src/auth/mod.rs:251`) and then stops offering it. A member
that hears none of that burst is never offered the record again while it stays
up. Design 03's catch-up paths are all boot-triggered, so they do not reach it.

An outsider can arrange the miss without holding a key or sending a frame: it
jams the victim's receiver for the few seconds the burst takes. The red-team
case `attack_jammed_through_the_revocation_flood` (`sim/scenarios/red_team.py`,
#297) measures it: 4 members, 2.4 GHz free space, a 1 mW jammer 5 m from the
victim for 10 s from the moment the order is issued (5 s also works).

| two minutes after the jam ends | victim holds the revocation | victim accepts the revoked node's data |
|---|---|---|
| no jammer (control) | yes | 0% |
| jammer | **no** | **100%** |

Every other member held the revocation. The victim admits the captured member,
routes to it and accepts all its data until the captured certificate expires,
or until the victim reboots and design 03's boot-time paths run. Ten seconds of
jamming buys that. It is a lasting failure of revocation, not the availability
loss design 09 §8.13 accepts, and it is recorded as `GAP`.

The same failure needs no attacker: a member behind a fade, asleep in a duty
cycle, or on a link that dropped the burst (#233) is left the same way.

## 2. Goals and non-goals

**Goals**
- A member that holds fewer live revocations than a 1-hop neighbour learns the
  rest with no reboot, no CA and no route. For a miss that ends before the
  neighbour's first re-offer (the #296 case: a jam of a few seconds), that is
  within `3 × i_max` of the miss ending (96 s at the default Trickle). For a
  miss of length `J` past the first re-offer it is within `min(J + 60 s,
  3,600 s) + 3 × i_max` (§4). Either bound holds whatever other neighbours on
  the same interface do, while at most `REV_DIGEST_PEERS` of them mismatch at
  once (§3.4 says what more costs).
- Nothing is sent on a mesh with no live revocations.
- A captured member cannot use the mechanism to make its neighbours send more
  than a bounded, backed-off amount.
- `no_std`, heap-free, and fixed state: the same code runs on the WL55.

**Non-goals**
- Authority. A neighbour's view is gossip; only design 03's CA-pull proves a
  view complete. This doc does not change that.
- A node that is jammed continuously. That is the availability loss §8.13
  accepts; this doc retries for as long as the mismatch lasts (§3.4), so a
  jammer has to keep working.
- Capacity. A node whose list is full (`revoked` is 4 on the WL55, 8 on the
  nRF, 32 on the default profile, 1,024 on `host`) cannot hold more, and this does not change what it
  evicts.

## 3. Design

### 3.1 The digest

Every member with at least one **live** revocation attaches one `RevDigest`
TVLV to **every** OGM it originates. The TVLV header's own `version` byte is 1
(as for `PrevSender`). Its value is 10 bytes:

| bytes | field | meaning |
|---|---|---|
| 0..4 | `digest` | XOR over live records of `Blake2s256(REV_DIGEST_LABEL ‖ record)[..4]` |
| 4 | `count` | number of live records, saturating at 255 |
| 5 | `flags` | bit 0 `full`: the list is at its capacity. Bits 1–7 are reserved: sent as 0, ignored on receipt |
| 6..10 | `wall` | the sender's wall-clock reading in unix seconds, big-endian `u32`; 0 if it has none (§3.2). `Clocked` holds a `u64`: the sender writes `min(t, u32::MAX)`, which is exact until 2106 |

On the wire that is 4 B of TVLV header plus 10 B: **14 B per originated OGM**,
and only while a revocation is live.

- **Live** depends on the node's `Clocked` state (`libs/wayfinder-auth/src/clock.rs`):
  - `At(t)`: `not_after > t + REV_DIGEST_EXPIRY_MARGIN_SECS` (propose 300 s);
    `wall = t`.
  - `AtLeast(f)`: the same test against the floor `f`; `wall = f`. A floor
    under-reports time, so this node may count a record a clocked neighbour
    already counts as expired. §3.2 makes that harmless.
  - `Unknown`: every held record is live (nothing is pruned, exactly as
    `prune_expired` behaves today); `wall = 0`.

  The margin keeps a record that is about to expire from being re-offered just
  before it dies.
- **XOR of per-record hashes** makes the digest independent of list order. Each
  record's 4-byte hash is computed once on `upsert` and cached beside it
  (4 B × the `revoked` capacity: 16 B on the WL55, 128 B on the default
  profile, 4 KB on `host`), and the node's own digest is recomputed only when
  the list changes or its clock crosses a record's margin. `ingest`'s dedup by
  MAC means no record appears twice, so XOR cannot cancel a pair.
- **Blake2s** is already linked for `MembershipCert::fingerprint`. No new
  crate. The label is a fresh domain separator (`b"wf-rev-digest-v1"`).
- **Absence means an empty set.** A node with no live revocation attaches
  nothing. This is how goal 2 holds, how the jammed victim of #296 is spotted
  (it sends no digest at all), and how a node on an older build looks (§6).
- **`wall` is never fed into this node's own clock.** It is used only to judge
  which of this node's records the sender would count (§3.2). Design 20's time
  sources are unchanged.

The digest is not covered by the OGM signature, like the `Revoke` records
that already ride the tail. §5 says why that is acceptable.

**Every OGM, not every Nth.** Absence has to mean "empty" on a recognisable
OGM, because the victim's only signal is the digest it does not send. An "every
Nth" rule has no such OGM: the seqno is one counter shared by all of a node's
interfaces (`libs/batman/src/engine.rs:2672`), so `seqno % N` lands on
different interfaces in turn and can put every designated OGM on one of them,
and a per-interface counter is invisible to the receiver. A smaller record does
not help either: the 4 B TVLV header alone exceeds 802.15.4's 2 B of headroom
(below).

**What the 14 B costs, per medium**, using design 27 §4.2's figures (an
originated lazy-auth OGM is 112 B, a full-cert OGM 260 B):

| Carrier | Originated lazy-auth, 112 → 126 B | Originated full-cert, 260 → 274 B |
|---|---|---|
| 802.15.4 (114 B per fragment) | **1 fragment → 2** | already 3 → 3 |
| BLE extended (231 B per fragment, 270 B cap) | 1 → 1 | **over the cap: the digest is left off** (below) |
| BLE legacy (18 B per fragment, 270 B cap) | at most one more fragment | over the cap, as extended |
| Raw LoRa, WL55 (250 B) | 1 → 1 | 2 → 2 |
| LoRa RYLR998 (178 B) | 1 → 1, +12.5% airtime | 2 → 2 |
| UDP / `Tap` | nothing | nothing |

The real cost is on 802.15.4: while any revocation is live, every originated
lazy-auth OGM there is two fragments. That is one extra fragment per node per
OGM interval (one per 32 s per interface at the default `i_max`), and it
raises the loss of an originated OGM from `p` to `1 − (1 − p)²` for a
per-fragment loss `p`, which the first hop's TQ sees. Forwarded OGMs are
already two fragments there (design 27 §4.2), so multi-hop TQ is unchanged.
§9.5 asks Ben to accept this; the alternative is no repair on 802.15.4.

**When the digest does not fit.** `augment_ogm` builds an own OGM to its one
interface's cap (design 45 Part 1). It writes the certificate or fingerprint
and the signature first, since an OGM without them is not sent; then the
digest; then `Revoke` records into what is left (design 45 already trims
those). If the digest does not fit after the mandatory TVLVs, the OGM goes
without it. The only such case in the tree is a full-cert OGM on BLE, which
design 45 §3.6 already warns about at startup. The neighbours then read that
node as empty and re-offer to it at its own backoff (§3.4): extra bytes,
never a lost record.

**Not part of `ogm_floor`.** Design 45's floor guards the engine's own
unchecked write (OGM header plus multicast TVLV). The digest is written by
`augment_ogm`, which checks every write against the cap and returns `None`
or omits, so it belongs with the certificate and signature in design 45's
"above the floor" case, not in the floor.

### 3.2 Who acts on a mismatch

A member compares a neighbour's digest only when all of these hold:

1. the OGM verified (`verify_ogm` returned `Verified`);
2. it came **directly from its originator**: the link sender equals the OGM's
   `orig`. A forwarded copy describes a node further away, and acting on it
   would make a whole mesh re-offer for one far node.
3. this node's own list has not changed for `REV_DIGEST_SETTLE_SECS` (propose
   30 s). While a normal flood is passing, every node's digest moves, and
   acting then would only duplicate what the flood is already sending.

It then judges its own list **as the neighbour would**: with `T` the
neighbour's `wall`, it takes `M_T`, the records it holds whose `not_after >
T + margin` (every record it holds when `T = 0`), and computes `d(M_T)` and
`|M_T|` from the cached per-record hashes (an O(`R`) XOR, no hashing). A
missing TVLV reads as `(digest 0, count 0, full = false, wall = 0)`. It acts
only if it may hold something the neighbour lacks.

The neighbour is **behind** when this node has a reading (`wall_mine ≠ 0`) and
`theirs.wall + margin < wall_mine`; a `wall` of 0 next to a clocked node is
always behind. A behind neighbour may still count records this node has
already pruned, and this node cannot see which, so its `count` and `full`
prove nothing about what it lacks. The shortcuts in rows 3 and 4 therefore
apply only to a neighbour that is not behind:

| neighbour vs. `M_T` | action |
|---|---|
| `M_T` is empty | nothing: there is nothing to offer |
| same digest | nothing; the neighbour **agrees** (§3.4) |
| different digest, not behind, `theirs.count > |M_T|` | nothing: they are ahead, and they will act on my OGM |
| different digest, not behind, `theirs.count < |M_T|`, `theirs.full` | nothing: they cannot hold more |
| different digest, otherwise (including every mismatch from a behind neighbour) | **re-offer** the records of `M_T` on the interface the OGM arrived on (§3.3), subject to §3.4 |

Judging in the neighbour's frame is what makes mixed clocks converge:

- **Clocked host `H`, clockless or floor-clocked board `B`, `B` missing
  nothing.** `B` still holds records `H` has pruned as expired. `B` judges at
  `H`'s `wall`, so those records are outside its `M_T`; it sees `H`'s set as
  its own and does nothing. `H` sees `B` behind, so any mismatch re-offers
  `H`'s live set to `B`, which `B` already holds and drops as duplicates.
  Neither re-offers an expired record. The digests never agree while `B`
  keeps its stale records, so this costs `H` its full §3.4 schedule toward
  `B`: seven re-offers in the first hour, then one an hour, each
  `ceil(|M_T| / 4)` OGMs of at most 384 B, for as long as `B` cannot prove the
  expiry. That is the price of closing the next case.
- **The same pair, `B` also missing a live record `Y`.** Take `H` holding
  `{Y}` and `B` holding `{E1, E2}`, both expired and pruned by `H`. Without
  the behind rule, `H` would read `B`'s count of 2 as "ahead" and `B` would
  read `H`'s count of 1 against its own empty `M_T`, and neither would ever
  act: #296 on the node class goal 4 names. With it, `H` sees `B` behind and
  re-offers `{Y}`; `B` ingests it.
- **Two hosts whose clocks differ by more than the margin.** Each judges the
  other's set at the other's time, so the comparison is exact.
- **Two clockless boards.** Both have `wall = 0` and count every held record;
  they agree once both hold the same set, and both prune nothing.
- **A board at `AtLeast` next to one at `Unknown`.** The `Unknown` board judges
  the `AtLeast` one at its floor, so it does not re-offer what the floor has
  already proved expired.

Equal counts with different digests means the sets differ both ways, so both
sides re-offer and each learns the other's records. A neighbour with fewer
records whose set is not a subset of mine gains mine first, and then the
counts tell the other side to act. Every step only adds records, and the union
is bounded, so the exchange ends.

### 3.3 Re-offering

To re-offer on interface `i`, a node clears bit `i` of the `crossed` mask
(design 45 §3.2) on every record of `M_T`. Design 45's first pass then
attaches those records to the next OGMs this node sends on `i`, up to
`MAX_REVOKE_PER_OGM` (4) per OGM, whatever their `floods_left`. Each record
crosses `i` once and is not offered again until the next re-offer.

So a re-offer costs `ceil(|M_T| / 4)` OGMs that were going out anyway, each at
most `4 × 96 B = 384 B` longer (a 92 B record plus its 4 B header). No new
frame, and never more than 384 B on any one OGM, whatever the list's size. On
a capped link, design 45's Part 1 and Part 2 already decide what fits.

The records ride the existing `Revoke` TVLV, so the victim ingests them on the
existing path (`ingest_revocations_from_tail`): root-signed, checked against
the trust anchor, deduplicated. Nothing on the receiving side is new.

**If this is built before design 45 §3.2:** set `floods_left = max(floods_left,
1)` on every record of `M_T` instead. That offers each record once on whichever
interface polls next rather than on `i`, so a multi-interface node may need
more than one re-offer to reach the victim. Correct, but less targeted; §9.3
asks whether to wait.

### 3.4 Backoff, per neighbour

The backoff is keyed by **(neighbour, interface)**, so one neighbour that
never converges (a liar, an older build, a node whose digest does not fit)
cannot slow the repair of another on the same interface.

`OgmAuth` holds a table of `REV_DIGEST_PEERS` entries, a capacity-profile
constant beside `revoked` (propose 4 on the WL55, 8 on the nRF and the default
profile, 16 on `host`). An entry is 16 B: the neighbour's `Mac` (6), the
interface (1), a backoff exponent (1), and two `u32` uptime seconds,
`next_allowed` and `agree_since` (0 while mismatching). That is 64 B, 128 B
and 256 B per profile.

- **First mismatch** from a neighbour with no entry: insert one at exponent 0
  and re-offer at once. The first re-offer is never delayed.
- **Later mismatch:** re-offer only if `now ≥ next_allowed`. A re-offer sets
  `next_allowed = now + min(REV_DIGEST_REARM_MIN_SECS × 2^exp,
  REV_DIGEST_REARM_MAX_SECS)` (propose 60 s and 3,600 s) and increments the
  exponent. A mismatch also sets `agree_since = 0`.
- **Agreement** (every row of §3.2's table but the last) sets `agree_since =
  now` if it is 0. The entry is removed once the neighbour has agreed
  continuously for `REV_DIGEST_REARM_MAX_SECS`. Waiting that long is what
  stops a liar from alternating agree and disagree to reset itself to the
  minimum each time.
- **This node's own list changes:** the table is cleared. A new revocation is
  a new reason to repair everyone.
- **The table is full** and a new neighbour mismatches: it may take over only
  a slot whose `next_allowed ≤ now`, preferring one that has agreed longest,
  then the earliest `next_allowed`. It **keeps that slot's exponent**: it
  re-offers at once, and `next_allowed` and the exponent advance from the
  slot's values, not from 0. If no slot is due, nothing is re-offered and
  nothing is evicted; the newcomer tries again on its next OGM. A slot's
  exponent therefore never goes back to 0 except when the slot is freed (an
  hour of agreement) or the table is cleared.

  The cost of overflow is then fixed by the table, not by the number of
  mismatching neighbours: at most `REV_DIGEST_PEERS` schedules run, so in the
  worst case `REV_DIGEST_PEERS × 7` re-offers in the first hour and
  `REV_DIGEST_PEERS` an hour after that (8 an hour on the default profile),
  each `ceil(|M_T| / 4)` OGMs of at most 384 B. A neighbour in the overflow
  set waits for a slot to come due, up to `REV_DIGEST_REARM_MAX_SECS`, but a
  re-offer is a broadcast (below), so any re-offer on its interface, whoever
  triggered it, repairs it first. Each entry needs a certificate of its own,
  so an outsider cannot fill the table.

A re-offer on `i` is a broadcast, so it reaches every neighbour on `i`, but it
advances only the backoff of the neighbour that triggered it.

The bound for a neighbour that never converges is then `|M_T|` records at most
once per `REV_DIGEST_REARM_MIN_SECS × 2^exp`: once at once, then after 60 s,
120 s, … and once an hour from the seventh re-offer (about 1 h 3 min in). The
cap is not removed, so a member that was jammed again during a re-offer is
retried, and a jammer has to come back every time. §4 gives what that costs
the jammer.

### 3.5 Strip on forward, in the engine

The digest describes its originator to that originator's 1-hop neighbours
only (§3.2, rule 2), so it is a **hop-local** record like `PrevSender`, and a
relay drops it. The engine already builds every re-flood in one walk over the
tail, `stamped_len` then `stamp_prev_sender`
(`libs/batman/src/engine.rs:1860-1880`, `libs/batman/src/wire.rs`), which
copies every record except the previous hop's `PrevSender`. Both functions
skip `RevDigest` by the same test. That costs no second pass and keeps
`stamped_len` exact. The router never rewrites the engine's output, and design
45's `trim_revocations` (which runs only for a deferred frame on a capped
interface) is not involved.

Why strip at all, with the numbers (design 27 §4.2: a forwarded lazy-auth OGM
is 122 B, a forwarded full-cert one 270 B):

| Carrier | Forwarded with the digest kept |
|---|---|
| 802.15.4 | 122 → 136 B, still 2 fragments |
| LoRa RYLR998 | 122 → 136 B, 1 fragment, +11.5% airtime on every relayed copy |
| BLE (270 B cap) | full-cert 270 → 284 B: **over the cap, never sent**, and design 45's trim only removes `Revoke` records |

Every relay pays it on every copy, for a record no receiver reads. Stripping
is safe because no signature covers it. A relay on an older build forwards it
verbatim, which costs bytes and changes nothing, because a receiver ignores a
digest that did not come directly from its originator.

The strip is a `libs/batman` behaviour change and the routing-engineer's to
build (they offered); it lands in the same PR as the `TvlvType` variant, with
a `wire.rs` unit test and a bounded fuzz run of the new skip (§10).

## 4. Correctness and edge cases

- **The jammed victim (#296), in seconds.** At the default Trickle
  (`i_max` 32 s, `libs/wayfinder/src/config.rs:34`), Trickle fires within
  `[I/2, I)` of each interval (`libs/batman/src/trickle.rs`), so in steady
  state the gap between two of a node's OGMs on one interface is at most
  `1.5 × i_max` = 48 s. A victim's own ingest does not reset its Trickle
  (`libs/batman/CLAUDE.md`, "inconsistency"), and neither does a re-offer, so
  steady state is the right worst case. After the jam ends:
  1. the neighbour must be past its settle window: 30 s from its own last list
     change, which was the flood itself, so this has normally passed;
  2. it hears the victim's next direct OGM, which has no `RevDigest`: at most
     48 s;
  3. its first re-offer to the victim is immediate (§3.4), so the records ride
     its next OGM on that interface: at most 48 s.

  **Short jam: `max(settle remaining, 1.5 × i_max) + 1.5 × i_max` = 96 s
  after the jam ends** on the default config, when the jam ends before the
  neighbour's first re-offer (the settle window plus the victim's next OGM:
  30–78 s after the flood). The #296 case (a 10 s jam) is this one. With a
  longer `i_max` (a per-link LoRa schedule) it scales as `3 × i_max`. If the
  victim's or the neighbour's Trickle has reset (a lost route during the jam
  does that), it is shorter.
- **Longer jam.** The jam blocks only the victim's receiver, so its OGMs still
  reach the neighbour, which keeps re-offering into the jam and backs off
  while it does. Re-offers go out at `t₀`, `t₀ + 60`, `+ 180`, `+ 420`,
  `+ 900`, `+ 1,860`, `+ 3,780` s and hourly after (each up to `3 × i_max`
  later on the air). A re-offer at `t₀ + 60(2^k − 1)` is followed by one
  `60 × 2^k` s later, which is its own offset plus 60 s. So for a jam that ends
  `J` seconds after the first re-offer, **the victim is repaired within
  `min(J + 60 s, 3,600 s) + 3 × i_max` after the jam ends**: roughly the jam's
  own length again, capped at an hour and 96 s. A 2-minute jam past the first
  re-offer costs up to 4 min 36 s after it ends; a 20-minute one up to 22 min
  36 s.
- **What a jammer pays to hold the victim.** Once the neighbour's entry is at
  the cap, the next re-offer is due exactly an hour after the last, and the
  attacker can read the last one off the neighbour's OGMs (its `Revoke`
  records). To defeat it, the attacker jams the victim's receiver from the
  moment it is due until the neighbour's next OGM after the victim's next OGM
  has passed: at most `3 × i_max` = 96 s. Every neighbour of the victim that
  holds the record runs its own schedule, so it costs **about 96 s of jamming
  per hour per such neighbour (2.7% duty each)**, after a first hour in which
  it must cover all seven re-offers. A list change anywhere upstream clears
  every table (§3.4) and restarts at once. That is targeted, low-duty jamming,
  cheaper than the sustained jamming design 09 §8.13 accepts. The backoff cap
  sets the price: 600 s would make it 16% duty per neighbour and would cost a
  non-converging neighbour 6 re-offers an hour instead of one. §9.2 puts the
  choice to Ben.
- **Ordinary flood.** A node that has just ingested a record is inside its
  settle window and does not act. A neighbour that has not ingested it yet sees
  `theirs.count > |M_T|` and does not act either. The flood itself delivers the
  record; nobody re-offers.
- **Expiry, and nodes without a wall clock.** §3.2 judges each comparison at
  the neighbour's `wall`, so a record one side has pruned and the other still
  holds never causes a re-offer from the side that holds it. A board behind its
  neighbour in time is re-offered to on any mismatch, so a board holding
  expired records and missing a live one is still repaired, at the cost §3.2
  states: one hourly re-offer from each clocked neighbour while the board keeps
  stale records. A clockless board keeps an expired record until its own clock
  can prove expiry, exactly as today; this doc does not change what it
  accepts.
- **Mixed capacities.** A WL55 with 4 records next to a host with 10 reports
  `full`, and the host does not act. A full node that cannot report it (an
  older build) is the backoff's case, on its own entry.
- **A neighbour that never converges** (a liar, an older build, a full-cert
  BLE node whose digest does not fit, a board with stale records) costs at
  most its own §3.4 bound and does not delay anybody else's repair while the
  table has room. More than `REV_DIGEST_PEERS` of them at once cost the
  table's fixed overflow bound (§3.4), and an overflow victim then waits for
  the next re-offer on its interface, up to `REV_DIGEST_REARM_MAX_SECS`.
- **Revocation of the neighbour itself.** If the record a member re-offers
  revokes the neighbour it is talking to, the neighbour discards it as usual
  (design 16), and is cut off by every other member. Its OGMs stop verifying,
  so its backoff entry is never touched again and is evicted first.
- **A node with no auth.** No `OgmAuth`, no digest, no comparison.

## 5. Security

**Threat model.** An outsider holds no key and can jam, record and replay, and
rewrite frames on air by overpowering them. A captured member holds a valid
certificate and key and can say anything in its own OGMs.

**After this change:**
- **The #296 attack no longer lasts unattended.** A jam that ends before the
  neighbour's first re-offer delays the victim's revocation by at most 96 s
  after it ends on the default Trickle (`3 × i_max`, §4). A jam of `J` seconds
  past that delays it by at most `min(J + 60 s, 3,600 s) + 96 s`. To keep the
  victim trusting the revoked node indefinitely, the attacker has to defeat
  every re-offer: in steady state about 96 s of targeted jamming per hour per
  neighbour holding the record (§4), at times it can predict. That is cheaper
  than the sustained jamming design 09 §8.13 accepts, and this doc does not
  close it; it turns ten seconds once into a recurring, observable cost (the
  `revocation_reoffers` rate in §7 stays non-zero while it lasts). The cap
  that sets the price is §9.2's decision.
- **An outsider cannot inject a digest.** It cannot originate an OGM that
  verifies, and a digest is read only from a verified OGM that came directly
  from its originator.
- **An outsider rewriting a member's tail on air** could make neighbours
  believe the victim's set matches theirs, or that its `wall` is far ahead so
  that nothing of theirs counts as live to it. That means overpowering every OGM
  the victim sends to every neighbour, for as long as it wants the victim kept
  uninformed. The same capability can already deny the victim its links
  outright, so this adds nothing a jammer does not have. Signing the digest
  would close it, but would change the OGM's signed message, and every node on
  an older build would then reject every new OGM (§8, alternative F).
- **A captured member** can lie to its neighbours. It can claim to be behind
  (or a `wall` of 0) and make each neighbour re-offer its records on one
  interface at that liar's own backoff: at most 384 B on any one OGM the
  neighbour sends anyway (§3.3), once at once, then after 60 s, 120 s, … and
  hourly after about an hour. Alternating agree and disagree does not reset
  it, because an entry is dropped only after an hour of agreement (§3.4). It
  can claim to be ahead, full, or a `wall` in the future, and so withhold its
  own repair, which only harms itself. It cannot forge a record, stop a
  neighbour ingesting one, or move anyone's clock: `wall` is never a time
  source. One captured member cannot slow another neighbour's repair; it takes
  one slot of the §3.4 table. `REV_DIGEST_PEERS` captured members around one
  node can fill it, and a victim there then waits for the next re-offer on its
  interface, up to an hour (§3.4); that needs that many certificates already
  compromised.
- **Disclosure.** A re-offer sends records to members that are entitled to
  every revocation already. The digest reveals the number of live revocations
  to anyone in radio range. That number is already visible during every flood.

**Fail closed.** A `RevDigest` whose value length is not 10, whose TVLV header
`version` is not 1, or that appears more than once in a tail is ignored as
though absent (`trace!` with `"drop: malformed rev digest"`, never `warn!`):
that reads as an empty set, which at worst makes a neighbour re-offer once
more at that neighbour's backoff. Non-zero reserved `flags` bits are ignored,
not refused, so a later version can give them meaning without old nodes
reading its digests as empty; a change that old nodes must not misread bumps
the header `version` instead. Nothing here removes a record, and a malformed
digest cannot make a node accept anything.

**Logging.** Re-offers are `debug!` with the neighbour's MAC, the interface,
the two counts and the new interval. No record bytes and no digest bytes.

## 6. Migration

`RevDigest` is a new TVLV type, so a node on an older build skips it as
unknown and sends none. A new node reads that as an empty set. If the old node
does hold revocations, the new node re-offers to it at that old node's own
backoff (§3.4: hourly after about an hour), and that entry does not slow
anybody else's repair. During a rolling upgrade a new node may have more than
`REV_DIGEST_PEERS` older-build neighbours holding revocations; it then pays
the table's fixed overflow cost (§3.4: `REV_DIGEST_PEERS` re-offers an hour
in steady state, 8 on the default profile), not one per neighbour per OGM.
The old node ingests what it
lacks, which helps it, and drops the duplicates. The cost ends when the old
node is upgraded.

The OGM signature and every existing TVLV are unchanged, so old and new nodes
verify each other as before.

## 7. Observability

- `revocation_reoffers`: a `RateEstimator` of re-offers per minute in
  `CentralRouter`, exposed through the management API (`add-metric`). A steady non-zero rate on a quiet mesh means a
  neighbour that does not converge: a liar, a capacity mismatch, or an older
  build.
- No alarm. A single re-offer is normal repair, not a fault. The metric is
  enough to find a neighbour that keeps causing them.

## 8. Alternatives considered

- **A. Re-flood every record periodically**, with no digest. No wire change,
  but every originated OGM's tail is re-flooded verbatim by every relay, so
  each period costs about `N² × R × 96 B` on a mesh of `N` nodes, whether
  anybody is missing anything or not. On a 50-node LoRa mesh with 32 live
  revocations that is roughly 7.7 MB a period. Rejected: the cost scales with
  the mesh rather than with the miss.
- **B. Trigger design 03 §3.7's `RevSyncReq` marker on a digest mismatch**
  instead of re-offering through the flood. A point-to-point paged reply is more
  targeted, but it needs two packet types and a reply path that are not built
  (design 03 §3.3), where this doc needs one TVLV and the `crossed` mask that
  design 45 already adds. If §3.7 is built later, the mismatch rule in §3.2 can
  trigger it instead, without changing the digest.
- **C. Rely on design 03 §3.4's CA-pull, re-checked periodically while up.**
  Authoritative, but it needs §3.2-§3.6, which are unbuilt and wait on Ben's
  sign-off of CA discovery (design 03 §10.9), and its proposed period is an
  hour. Recommended as a backstop once built (§9.4), not as the fix.
- **D. A longer `REVOKE_FLOOD_BUDGET`.** Raising it only makes the jam
  longer. The attacker sets the jam's length; the defender would pay for it on
  every revocation.
- **E. Accept it as a stated limit in design 09.** Rejected: ten seconds of a
  1 mW jammer buys indefinite trust in a revoked member.
- **F. Sign the digest** by adding it to the OGM's signed message. Closes the
  on-air rewrite in §5, but every node on an older build rejects every new OGM,
  so it is a flag-day change to the mesh's authentication, for a threat that
  already has the power to jam. Rejected.

## 9. Decisions for Ben

1. **Fix #296 this way at all**, rather than with alternative B or C.
   Recommendation: yes. It needs one TVLV and no new packet type, costs nothing
   on a mesh with no live revocations, and reuses the existing flood path to
   deliver.
2. **The constants**: 300 s expiry margin, 30 s settle, 60 s to 3,600 s
   per-neighbour backoff with removal after 3,600 s of agreement, and
   `REV_DIGEST_PEERS` of 4 / 8 / 16 (WL55 / nRF and default / host). The
   true worst cases these give, on the default Trickle:
   - repair within 96 s of a jam's end when the jam ends before the
     neighbour's first re-offer (30–78 s after the flood), and within
     `min(J + 60 s, 3,600 s) + 96 s` for a jam that runs `J` seconds past it;
   - an attacker holds the victim indefinitely with about 96 s of targeted
     jamming per hour per neighbour holding the record (2.7% duty each);
   - a neighbour that never converges (including a board with stale records
     next to a clocked node) costs 7 re-offers in its first hour and one an
     hour after, each at most 384 B on an OGM that was going out anyway;
   - more than `REV_DIGEST_PEERS` such neighbours cost at most
     `REV_DIGEST_PEERS` re-offers an hour in total, and a victim among them
     waits up to an hour and 96 s.

   The 3,600 s cap is the lever between the second and third lines: 600 s
   raises the attacker's cost to about 16% duty per neighbour, and costs six
   re-offers an hour per non-converging neighbour instead of one.
   Recommendation: accept them with the 3,600 s cap. A captured member is the
   cheaper attack on revocation (it simply keeps routing), and a recurring 2.7%
   duty jam is visible in §7's metric; the red-team cases and unit tests pin
   each number, so the cap can be lowered with evidence later.
3. **Build after design 45 §3.2** (the `crossed` mask, Part 1 PR 3, which is
   the security-engineer's) or before it with the `floods_left` fallback in
   §3.3. Recommendation: after. The fallback re-offers on the wrong interface
   on a multi-interface node, and #304 has already started design 45's order.
4. **Periodic CA-pull as a backstop** (design 03 §10.5, steady-state
   re-check). Recommendation: yes, but as part of design 03's CA-pull work, not
   this doc. This doc repairs a node from its neighbours. Only the CA can tell a
   node that its neighbours are missing something too.
5. **The digest on 802.15.4.** Carried on every originated OGM, it takes an
   originated lazy-auth OGM there from one fragment to two for as long as any
   revocation is live (§3.1): one extra fragment per node per OGM interval,
   and a higher loss rate for the first hop's TQ to see. The alternative is to
   leave it off on 802.15.4 interfaces, and then a member reachable only over
   802.15.4 is never repaired. Recommendation: carry it; revocation that holds
   is worth one fragment per 32 s.

## 10. Tests (written first)

Unit, in `libs/wayfinder/src/auth/`:
- the digest is the same for the same set in any order, differs when one
  record differs, and excludes records within the expiry margin;
- an empty set attaches no `RevDigest`; a non-empty one attaches exactly one,
  with `count`, `full` and `wall` set;
- the digest's liveness and `wall` under each `Clocked` state: `At` and
  `AtLeast` exclude records inside the margin and send their reading;
  `Unknown` counts every held record and sends `wall = 0`;
- **a clockless (`Unknown`) board holding a record a clocked (`At`) host has
  pruned**: judged at the host's `wall`, the board does not re-offer it, and
  the host re-offers only its own live set; the same for `AtLeast` against
  `Unknown`;
- **a clockless board holding two expired records and missing one live one is
  repaired**: the host reads it as behind, ignores its higher count, and
  re-offers the live record, which the board ingests; the same with the board
  at an `AtLeast` floor more than the margin behind;
- each row of the §3.2 table, plus the forwarded-copy rule and the settle
  window;
- a re-offer clears `crossed` bit `i` only, on the records of `M_T` only, and
  the next OGM on `i` carries them;
- `augment_ogm` writes the digest after the signature and before `Revoke`
  records, and leaves it off, sending the OGM anyway, when the cap leaves no
  room for it;
- the per-neighbour backoff: the first re-offer is immediate; it doubles and
  caps for that neighbour only; a second neighbour's first re-offer on the
  same interface is immediate while the first is backed off; alternating
  agree/disagree does not reset it; an hour of agreement removes the entry; a
  list change clears the table; the re-offer times follow §4's schedule
  (`t₀`, `+60`, `+180`, … `+3,780` s, then hourly);
- table overflow: with `REV_DIGEST_PEERS + 1` neighbours mismatching on one
  interface, a newcomer to a full table is not re-offered to until a slot is
  due, then takes it with that slot's exponent; over a simulated two hours the
  total re-offers stay within `REV_DIGEST_PEERS × 7` in the first hour and
  `REV_DIGEST_PEERS` in the second;
- a `RevDigest` of the wrong length, the wrong header version, or present
  twice reads as absent; one with reserved `flags` bits set is read normally.

Engine, in `libs/batman/src/wire.rs` (the routing-engineer's PR):
`stamp_prev_sender` and `stamped_len` drop a `RevDigest` record from the
re-flood, `stamped_len` stays exact for a tail carrying one, and every other
record is copied unchanged and in order.

Fuzz: `RevDigest` joins the type list of `libs/batman/fuzz`'s `find_tvlv`
target in the PR that adds the variant, and that PR runs the target (which
reaches `stamp_prev_sender`'s new skip) for a bounded few minutes. The 10-byte
value parse in `auth/` is reached through the existing `verify_ogm` fuzz
target, which gets a seed OGM carrying a digest, and is run the same way.

Sim: `attack_jammed_through_the_revocation_flood` flips from `GAP` to `HELD`,
and its finding states why: on the scenario's default Trickle (`i_max` 32 s),
its 10 s jam ends before the neighbours' first re-offer, so the victim holds
the revocation **within 96 s of the jam's end**, and its delivery from the
revoked node is 0%. The control run is unchanged. A long-jam variant (a
120 s jam) asserts the §4 bound for `J` past the first re-offer instead, so
the doc's longer-jam number is measured rather than claimed. A second
case, a captured member that lies about its digest on the victim's interface,
checks two things against §3.4: what it makes its neighbours send stays within
the bound, and the jammed victim's repair still lands within 96 s.

## 11. Key files

- `libs/batman/src/wire.rs:300` — `TvlvType`, after `PrevSender = 0x84`;
  `stamped_len` and `stamp_prev_sender` below it, which drop the record.
- `libs/batman/fuzz/fuzz_targets/find_tvlv.rs` — the type list.
- `libs/wayfinder/src/auth/mod.rs:251` — `REVOKE_FLOOD_BUDGET` and the new
  constants beside it; the per-neighbour backoff table in `OgmAuth`, and
  `prune_expired`'s `Clocked` guard (`:1149`).
- `libs/wayfinder-auth/src/clock.rs:61` — `Clocked`, which sets `wall`.
- `libs/wayfinder/src/auth/revocation_list.rs` — the cached digest, updated in
  `upsert` and `prune_expired`; the re-offer.
- `libs/wayfinder/src/auth/ogm.rs:53` — `augment_ogm*`: attach the digest;
  `verify_ogm` returns it for comparison.
- `libs/wayfinder/src/lib.rs:1827` — `authenticate_inbound`: hand
  `frame.src` and the interface to the comparison.
- `libs/wayfinder-auth/src/cert.rs:200` — the `Blake2s256` use to copy.
- `sim/scenarios/red_team.py:3774` — the case that measures it.
