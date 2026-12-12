# 48 — A member that missed the revocation flood learns it from its neighbours

**Status:** Proposed. Fixes #296. Awaiting Ben's decisions in §9 before any
code.

Amends design 03's steady state. Design 03 repairs a node that *restarted*
(§3.1 persistence, §3.7 peer catch-up and §3.4 CA-pull, all triggered at boot).
This doc repairs a node that *stayed up* and missed the flood anyway.

**Scope:**
- `libs/batman/src/wire.rs`: one new OGM-tail TVLV, `TvlvType::RevDigest =
  0x85`.
- `libs/wayfinder/src/auth/`: compute and attach this node's digest
  (`ogm.rs`), compare a neighbour's (`revocation.rs`), and re-offer held
  records on that neighbour's interface (`revocation_list.rs`).
- `libs/wayfinder/src/lib.rs`: pass the link sender and the interface index
  into the comparison, and strip the TVLV from a forwarded OGM.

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
  rest within a few of that neighbour's OGM intervals, with no reboot, no CA
  and no route.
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
  nRF, 32 on a host) cannot hold more, and this does not change what it
  evicts.

## 3. Design

### 3.1 The digest

Every member with at least one **live** revocation attaches one `RevDigest`
TVLV to the OGMs it originates. Its value is 6 bytes:

| bytes | field | meaning |
|---|---|---|
| 0..4 | `digest` | XOR over live records of `Blake2s256(REV_DIGEST_LABEL ‖ record)[..4]` |
| 4 | `count` | number of live records, saturating at 255 |
| 5 | `flags` | bit 0 `full`: the list is at its capacity; the rest are 0 |

On the wire that is 4 B of TVLV header plus 6 B: **10 B per originated OGM**,
and only while a revocation is live.

- **Live** means `not_after > now_unix + REV_DIGEST_EXPIRY_MARGIN_SECS`
  (propose 300 s). A record about to expire is left out on every node, so two
  nodes whose clocks differ by less than the margin agree about it.
- **XOR of per-record hashes** makes the digest independent of list order, so
  two nodes holding the same set in a different order agree. It is recomputed
  only when the list changes (`upsert`, `prune_expired`) and cached, so an OGM
  pays a copy, not a hash. `ingest`'s dedup by MAC means no record appears
  twice, so XOR cannot cancel a pair.
- **Blake2s** is already linked for `MembershipCert::fingerprint`. No new
  crate. The label is a fresh domain separator (`b"wf-rev-digest-v1"`).
- **Absence means an empty set.** A node with no live revocation attaches
  nothing. This is how goal 2 holds, and it is also how a node on an older
  build looks (§6).

The digest is not covered by the OGM signature, like the `Revoke` records
that already ride the tail. §5 says why that is acceptable.

### 3.2 Who acts on a mismatch

A member compares a neighbour's digest only when all of these hold:

1. the OGM verified (`verify_ogm` returned `Verified`);
2. it came **directly from its originator**: the link sender equals the OGM's
   `orig`. A forwarded copy describes a node further away, and acting on it
   would make a whole mesh re-offer for one far node.
3. this node's own list has not changed for `REV_DIGEST_SETTLE_SECS` (propose
   30 s). While a normal flood is passing, every node's digest moves, and
   acting then would only duplicate what the flood is already sending.

It then compares `(theirs.digest, theirs.count)` with its own, reading a
missing TVLV as `(0, 0, full = false)`, and acts only if it may hold something
the neighbour lacks:

| neighbour vs. me | action |
|---|---|
| same digest | nothing |
| different digest, `theirs.count > mine.count` | nothing: they are ahead, and they will act on my OGM |
| different digest, `theirs.count < mine.count`, `theirs.full` | nothing: they cannot hold more |
| different digest, otherwise | **re-offer** on the interface the OGM arrived on (§3.3) |

Equal counts with different digests means the sets differ both ways, so both
sides re-offer and each learns the other's records. A neighbour with fewer
records whose set is not a subset of mine gains mine first, and then the
counts tell the other side to act. Every step only adds records, and the union
is bounded, so the exchange ends.

### 3.3 Re-offering

To re-offer on interface `i`, a node clears bit `i` of the `crossed` mask
(design 45 §3.2) on every live record it holds. Design 45's first pass then
attaches those records to the next OGMs this node sends on `i`, up to
`MAX_REVOKE_PER_OGM` (4) per OGM, whatever their `floods_left`. Each record
crosses `i` once and is not offered again until the next re-offer.

So a re-offer costs `ceil(R / 4)` OGMs that were going out anyway, each about
`96 B × min(R, 4)` longer (a 92 B record plus its 4 B header). No new frame.
On a capped link, design 45's Part 1 and Part 2 already decide what fits.

The records ride the existing `Revoke` TVLV, so the victim ingests them on the
existing path (`ingest_revocations_from_tail`): root-signed, checked against
the trust anchor, deduplicated. Nothing on the receiving side is new.

**If this is built before design 45 §3.2:** set `floods_left = max(floods_left,
1)` on every live record instead. That offers each record once on whichever
interface polls next rather than on `i`, so a multi-interface node may need
more than one re-offer to reach the victim. Correct, but less targeted; §9.3
asks whether to wait.

### 3.4 Backoff

One re-offer per interface is allowed per `rearm_interval`. State is one
`u64` (next allowed instant) and one `u16` (current interval) per interface,
held in `OgmAuth`: 10 B × `MAX_INTERFACES`, so 80 B on a host and 10 B on the
WL55.

- The interval starts at `REV_DIGEST_REARM_MIN_SECS` (propose 60 s).
- Each re-offer on `i` doubles it for `i`, up to `REV_DIGEST_REARM_MAX_SECS`
  (propose 3,600 s).
- It resets to the minimum when this node's own list changes.

The backoff bounds two cases that would otherwise re-offer forever: a captured
member that lies about its digest, and a neighbour that keeps evicting (a full
list whose `full` bit it does not report, or a node on an older build). In
both, the cost falls to `R` records once an hour per interface. The cap is not
removed, so a member that was jammed again during a re-offer is retried, and a
jammer has to come back every time.

### 3.5 Strip on forward

The digest describes its originator to that originator's 1-hop neighbours
only (§3.2, rule 2). Carrying it further costs 10 B on every forwarded copy
and is read by nobody. A relay removes `RevDigest` from the tail before it
re-floods, in the same router-layer tail walk as design 45 Part 2's
`trim_revocations`. That is safe because no signature covers it. A relay on an
older build forwards it verbatim, which costs bytes and changes nothing,
because a receiver ignores a digest that did not come directly from its
originator.

## 4. Correctness and edge cases

- **The jammed victim (#296).** The jam ends. The victim's next OGM reaches a
  neighbour with no `RevDigest` (its set is empty) while that neighbour holds
  the record. The neighbour's own list has been unchanged for longer than the
  settle time, so it re-offers on that interface, and the record crosses on its
  next OGM. Latency: one victim OGM interval plus one neighbour OGM interval,
  after the settle time has passed since the flood.
- **Ordinary flood.** A node that has just ingested a record is inside its
  settle window and does not act. A neighbour that has not ingested it yet sees
  `theirs.count > mine.count` and does not act either. The flood itself
  delivers the record; nobody re-offers.
- **Expiry.** A record near `not_after` leaves every node's digest at the same
  margin, so it does not cause a mismatch unless two clocks differ by more
  than 300 s. Then the mismatch lasts until both have pruned it, and the
  backoff bounds what it costs.
- **Mixed capacities.** A WL55 with 4 records next to a host with 10 reports
  `full`, and the host does not act. A full node that cannot report it (an
  older build) is the backoff's case.
- **Revocation of the neighbour itself.** If the record a member re-offers
  revokes the neighbour it is talking to, the neighbour discards it as usual
  (design 16), and is cut off by every other member. Nothing changes.
- **A node with no auth.** No `OgmAuth`, no digest, no comparison.

## 5. Security

**Threat model.** An outsider holds no key and can jam, record and replay, and
rewrite frames on air by overpowering them. A captured member holds a valid
certificate and key and can say anything in its own OGMs.

**After this change:**
- **The #296 attack no longer lasts.** A short jam delays the victim's
  revocation by about two OGM intervals after the jam ends. To keep the victim
  trusting the revoked node, the attacker has to defeat every re-offer, which
  keeps coming every hour at the latest for as long as the mismatch lasts. That
  is the sustained jamming design 09 §8.13 already treats as an availability
  attack.
- **An outsider cannot inject a digest.** It cannot originate an OGM that
  verifies, and a digest is read only from a verified OGM that came directly
  from its originator.
- **An outsider rewriting a member's tail on air** could make neighbours
  believe the victim's set matches theirs. That means overpowering every OGM
  the victim sends to every neighbour, for as long as it wants the victim kept
  uninformed. The same capability can already deny the victim its links
  outright, so this adds nothing a jammer does not have. Signing the digest
  would close it, but would change the OGM's signed message, and every node on
  an older build would then reject every new OGM (§8, alternative F).
- **A captured member** can lie to its neighbours. It can claim to be behind
  and make each neighbour re-offer `R` records on one interface at backoff
  cadence: at most `R × 96 B` per interface per interval (3 KB at `R` = 32),
  starting once a minute and falling to once an hour, on OGMs those
  neighbours send anyway. It can claim to be ahead, or
  full, and so withhold its own repair, which only harms itself. It cannot
  forge a record or stop a neighbour ingesting one.
- **Disclosure.** A re-offer sends records to members that are entitled to
  every revocation already. The digest reveals the number of live revocations
  to anyone in radio range. That number is already visible during every flood.

**Fail closed.** A `RevDigest` whose length is not 6, or whose version is not
1, is ignored as though absent (`trace!`, never `warn!`): that reads as an
empty set, which at worst makes a neighbour re-offer once more. It never
removes a record. A malformed digest cannot make a node accept anything.

**Logging.** Re-offers are `debug!` with the neighbour's MAC, the interface,
the two counts and the new interval. No record bytes and no digest bytes.

## 6. Migration

`RevDigest` is a new TVLV type, so a node on an older build skips it as
unknown and sends none. A new node reads that as an empty set. If the old node
does hold revocations, the new node re-offers to it at backoff cadence (one
per hour per interface after a few minutes). The old node ingests what it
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
   backoff. Recommendation: accept them; the red-team case and a unit test pin
   each one, so they can be tuned with evidence later.
3. **Build after design 45 §3.2** (the `crossed` mask, Part 1 PR 3, which is
   the security-engineer's) or before it with the `floods_left` fallback in
   §3.3. Recommendation: after. The fallback re-offers on the wrong interface
   on a multi-interface node, and #304 has already started design 45's order.
4. **Periodic CA-pull as a backstop** (design 03 §10.5, steady-state
   re-check). Recommendation: yes, but as part of design 03's CA-pull work, not
   this doc. This doc repairs a node from its neighbours. Only the CA can tell a
   node that its neighbours are missing something too.

## 10. Tests (written first)

Unit, in `libs/wayfinder/src/auth/`:
- the digest is the same for the same set in any order, differs when one
  record differs, and excludes records within the expiry margin;
- an empty set attaches no `RevDigest`; a non-empty one attaches exactly one,
  with `count` and `full` set;
- each row of the §3.2 table, plus the forwarded-copy rule and the settle
  window;
- a re-offer clears `crossed` bit `i` only, and the next OGM on `i` carries the
  records;
- the backoff doubles, caps at the maximum, and resets on a list change;
- a `RevDigest` of the wrong length or version reads as absent.

Router, in `libs/wayfinder/src/lib.rs` tests: a forwarded OGM leaves the relay
without its `RevDigest`.

Sim: `attack_jammed_through_the_revocation_flood` flips from `GAP` to `HELD`,
and its finding states why: the victim holds the revocation within two OGM
intervals of the jam's end, and its delivery from the revoked node is 0%. The
control run is unchanged. A second case, a captured member that lies about its
digest, measures what it makes its neighbours send and checks it against the
§3.4 bound.

## 11. Key files

- `libs/batman/src/wire.rs:300` — `TvlvType`, after `PrevSender = 0x84`.
- `libs/wayfinder/src/auth/mod.rs:251` — `REVOKE_FLOOD_BUDGET` and the new
  constants beside it; the backoff state in `OgmAuth`.
- `libs/wayfinder/src/auth/revocation_list.rs` — the cached digest, updated in
  `upsert` and `prune_expired`; the re-offer.
- `libs/wayfinder/src/auth/ogm.rs:53` — `augment_ogm*`: attach the digest;
  `verify_ogm` returns it for comparison.
- `libs/wayfinder/src/lib.rs:1827` — `authenticate_inbound`: hand
  `frame.src` and the interface to the comparison.
- `libs/wayfinder-auth/src/cert.rs:200` — the `Blake2s256` use to copy.
- `sim/scenarios/red_team.py:3774` — the case that measures it.
