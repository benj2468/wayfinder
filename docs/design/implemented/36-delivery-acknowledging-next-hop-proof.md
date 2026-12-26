# 36 — A next-hop proof that acknowledges delivery

**Status:** Implemented. Accepted with every recommendation in §9 (wf-208, 2026-12-20). For
#121 (wf-121). Where the build differs from the text below, and what it
measured, is in §11. Left for later: the per-neighbour figures of §6 (wf-3ll3).

**Scope:** `libs/wayfinder/src/auth/` (`proof.rs`, `pairwise.rs`, `mod.rs`): the
next-hop proof response and a per-neighbour delivery ledger. Also
`libs/wayfinder-alarm` (one new `AlarmKind`) and `sim/scenarios/red_team.py`.
Two small out-of-lane edits, each named where it is needed: about ten lines in
`libs/wayfinder-driver-core`'s `plan_dispatch` (§4.2), and one read-only query
in `libs/batman` (§4.6). The `NextHopResponse` body grows by 8 bytes; its
header and every other frame are unchanged. **Not touched:** `libs/batman`'s
selection, scheduling and backoff, the OGM, the directed trailer, and the
`LinkT`/`FrameIo` surface.

The number is 36, not 35, so it is not confused with the design 35 of #184,
which Ben declined.

## 1. Motivation

`attack_wormhole_blackhole` (`sim/scenarios/red_team.py:3286`) is the
red-team suite's one open `GAP` (`sim/tests/test_red_team.py:104`, re-run on
`862e5ef7`). Two keyless radios, one near `hq` and one near `field`, sit four
hops apart. They repeat every frame verbatim, *except* application data, which
they swallow. `field` hears `hq`'s real signed OGMs. It challenges `hq` to prove
it is a next hop, and the challenge reaches `hq`, which answers it. On seeds
0-9, `field -> hq` moves from `r3` (TQ 215, 100% delivery) to `hq` (TQ 245, 0%
delivery) within 0.8-3.8 s, depending on tunnel latency (#121's table). TQ stays
at 245 the whole time.

Design 09 accepted the relay as a residual risk
(`docs/design/implemented/09-mesh-auth-gaps.md:447`), and the argument it gives
is half right:

> if she relays honestly she is a working route ... The moment she stops
> relaying in order to blackhole, the next challenge fails and the route drops.

The first half holds. The second half assumes the attacker relays everything or
nothing. She does not need to: every mesh frame names its sub-type in clear at
a fixed offset (`DATA_PACKET_TYPES`, `sim/src/wayfinder_sim/wormhole.py`). A
tunnel that carries OGMs, challenges and responses but drops `Unicast` keeps
the proof passing and the route captured. The proof shows that `hq`'s key is
reachable *now*. It says nothing about whether the data sent to `hq` arrives,
and the attack lives in that gap.

## 2. Goals and non-goals

**Goal:** a next hop keeps its proof only if the directed frames this node sent
it since the previous proof mostly arrived. A tunnel that passes control
traffic and swallows data then fails its proof. The route then falls back to
the honest path, and an alarm names the neighbour.

**Non-goals:**

- *Distance bounding.* Design 09 already explains why: on LoRa, modulation
  latency dwarfs propagation (§8, option B).
- *An insider that forwards selectively.* A member next hop that accepts frames
  and drops them onward passes this check honestly. Its tail is an end-to-end
  problem, and roadmap 2.1 (the data-plane signal, ml lane) is for it. §7 says
  how the two fit together.
- *Flooded `Bcast` data.* It carries no pairwise tag
  (`libs/wayfinder-driver-core/src/lib.rs:275`), so no per-hop count of it can
  be trusted. Design 27's group key is the path to covering it.
- *Confidentiality.* A tunnel that carries everything is a working route that
  can read the traffic. That is design 27's problem.

## 3. Threat model

The attacker holds no mesh credential. She has radios at two places and an
out-of-band channel between them. She can hear, drop, delay and re-emit any
frame verbatim, and classify it by its clear header, its length and its timing.
She cannot forge or alter a pairwise tag or a signature.

After this change she has three choices, each bounded in §4.5. She can carry
at least `DELIVERY_FLOOR` of the directed frames, which makes her a lossy
working route. She can blackhole, and lose the route after one window (§5.3)
followed by a quarantine that doubles each time she tries again. Or she can
alternate, which holds her to blackholing about 15% of the time,
paid for with eight judged windows carried at the floor. In every case the
alarm in §6 is raised, so silence is no longer one of her options. A tunnel
that is the only path anywhere is alarmed but not refused (§4.6), because
refusing it would deliver nothing either way.

## 4. Design

### 4.1 A delivery ledger, separate from the key cache

The counts live in a table of their own, `OgmAuth::delivery`, and **not** in
`NeighborKeys`. `verify_ogm` re-caches a neighbour on every verified OGM
(`auth/ogm.rs:388`), and `cache_neighbor` overwrites a matching entry whole
(`*slot = keys`, `auth/pairwise.rs:654`) or, with the table full, slot 0
(`:655-667`). Counts kept in that entry would be reset several times per proof
window, and a tunnel relaying `hq`'s OGMs would keep the resets going for free.

```
struct DeliveryRow {
    mac: Mac,
    ed_pubkey: [u8; 32],   // the identity the counts belong to
    epoch: u32,            // random, drawn when this row is created
    sent: u32,             // directed frames committed to this neighbour
    accepted: u32,         // directed frames from this neighbour we accepted
    baseline: Option<Baseline>,  // (sent, peer_epoch, peer_accepted) at last judged-or-anchored proof
    strikes: u8,
    clean_rounds: u8,      // consecutive judged passes since the last strike change
    quarantine_until: Option<Millis>,
    last_used: Millis,     // for eviction
}
delivery: HVec<DeliveryRow, MAX_NEIGHBOR_KEYS>
```

One row holds both directions for one peer: what this node sends it (used when
this node challenges) and what this node accepts from it (reported when this
node answers). A row is created on first need: a challenge issued, a directed
frame committed, or a directed frame accepted.

**When a row resets, and when it does not.**

- **A re-cache of the same identity never touches the row.** The row is keyed
  on `mac` and checked against `ed_pubkey`. A renewal, a re-flooded OGM, or a
  `cache_neighbor` slot-0 overwrite and later re-admission leaves the counts,
  the baseline and the strikes as they were. This includes an
  agreement-key-only rotation: the pairwise key changes, but the identity is
  the same, and so are the counts.
- **A different identity at the same MAC replaces the row.** That is a new
  peer as far as the counts go, and it can happen only at the release points
  `cache_neighbor` already documents (expiry, revocation, reboot).
- **Ledger eviction.** With the ledger full, a new row takes the slot with the
  oldest `last_used` among rows that have no strikes and no quarantine. Rows
  with either are never evicted, so a quarantine cannot be shed by churning the
  table. `last_used` moves on every challenge issued, response answered and
  frame counted. If every row is protected, no row is created, the proof is
  refused, and `delivery_ledger_full` is counted. Filling the ledger with
  protected rows takes `MAX_NEIGHBOR_KEYS` peers that each failed a judged
  check, and each of those raises an alarm.

The cost is 80 bytes a row: 5 KiB on the host profile (64 rows), 640 B on the
tiny one (8).

**What a forced reset is worth.** Nothing, by construction. A proof that
cannot be judged, because the challenger has no baseline or because the
responder's epoch changed, **earns no credit** (§4.4, step 2). It anchors a new
baseline and returns `false`. One refused round does not lapse an existing
proof: that takes `MAX_MISSED_PROOFS` (`libs/batman/src/lib.rs:106`). So an
attacker who forces a reset every round only makes her own proof lapse, and one
who forces it now and then still meets a judged window after each reset.

The price for honest nodes is one extra proof round when a neighbour is first
proven, or after a reset. An unproven neighbour is retried at the backoff floor
(`challenge_backoff_ms`, `i_min << 0`, `libs/batman/src/engine.rs:575`), so cold
start is about one `i_min` slower. Test 16 measures it.

### 4.2 What is counted, and where

Only frames under `RequiredProof::Tag` are counted: the pairwise-tagged,
replay-windowed sub-types (`Unicast`, `Mcast`, `NextHopChallenge`, `CertReq`
and the rest that `required_proof` maps to `Tag`). Two forms are left out on
both sides, so the two ends agree:

- `NonceTag` (the proof response itself). On the receiving side it goes through
  `accept_recv_counter` and `spend_late_counter`, not through `verify_directed`,
  so a late response is never counted as delivered data.
- `Fanout` (signed multicast to several next hops). One transmission has
  several audiences, so there is no single `sent` to bump.

**`accepted`** is bumped in `verify_directed` (`auth/pairwise.rs:226`), on the
`Accepted` arm only. That function owns `recv_counters`, and the bump goes into
the `delivery` row, not into `recv_counters`.

**`sent`** is bumped only once a frame is committed to at least one interface.
`plan_dispatch` tags the frame (`libs/wayfinder-driver-core/src/lib.rs:1453`)
before it applies the transmit gate and the no-route check (`:1483`, `:1494`,
`:1509`), so counting in `tag_directed` would count a frame dropped locally,
for example one routed out a `tx_data`-off link, as sent and lost. The change:

- `tag_directed_into` returns the `RequiredProof` form it applied, next to the
  length.
- At the end of `plan_dispatch`, if `targets` is non-empty and the form was
  `Tag`, it calls `OgmAuth::note_directed_sent(dst)` once.

That is about ten lines in `wayfinder-driver-core`, which is out of lane, and
the PR lists it. All three shells dispatch through `plan_dispatch`, so they all
get it. A frame the link itself then drops (a full radio queue, a send error)
still counts as sent. That loss is real loss toward the neighbour, and the
floor and test 14 have to absorb it.

### 4.3 Wire: the response carries the responder's epoch and count

`NextHopResponse` (`libs/batman/src/wire.rs:855`) keeps its 2-byte header.
Today its body is the 16-byte tag. It becomes:

```
[ epoch: u32 LE ][ accepted_from_challenger: u32 LE ][ tag: 16 ]
```

with

```
tag = frame_tag(pairwise_key, 0, resp_context(responder_mac), nonce || epoch_le || accepted_le)
```

Both fields are covered by the same tag as the nonce, so a keyless relay cannot
alter either. The response grows from 18 to 26 bytes, plus the directed
trailer. `answer_challenge` reads both from the responder's `delivery` row for
the challenger, creating it if needed.

**As built.** The row keeps the first 8 bytes of the identity key instead of
all 32 (§4.1), since it only has to notice a change of identity. With the epoch
a row is 32 B, down from 52 B. That matters on the WL55, whose deepest stack
chain grows with the router: the 32-byte key would have left 8 B under its
limit. The epoch is a draw from the nonce session (design 51) under its own
domain, `wf-delivery-epoch-v1`. A node with no session keeps no row and answers
no challenge, so it never reports a repeated epoch. `sent_at_issue` is not added until
the check that reads it.

**The check waited for wf-0ovf and wf-bw8g, which are done.** On firmware older
than those, an unseeded responder derives its epoch from
its identity seed and a counter that starts at 0 on every boot, so on a quiet
link a repeat is the likely outcome. Step 2 of §4.4 then does not see the
restart, and step 5 compares a restarted count with the old baseline. If the
new count has passed the baseline by only a little, an honest neighbour gets a
strike. If it is still below, `da` wraps to a huge number and the round passes
unjudged. The challenger cannot tell a repeated epoch from a continued one, so
the check does not try to handle it. Every board that holds a credential now
seeds a session, but a mesh must run seeded firmware on every node
before any node runs the check.

The epoch replaces the earlier wrap heuristic for spotting a responder whose
count began again. A responder that restarts, or evicts the challenger's row,
starts a new row with a fresh random epoch. Without it, a restarted count that
had already climbed past the old baseline would read as a small honest `da` and
fail a working link.

`OutstandingChallenge` (`auth/mod.rs:582`) gains `sent_at_issue: u32`, the
challenger's `sent` for that neighbour when the nonce went out.

### 4.4 The check, in `verify_challenge_response`

It runs after the tag verifies. `(s0, e0, a0) = baseline`, and `(e1, a1)` is
what the response reports:

1. **Quarantined:** if `now < quarantine_until`, return `false` and touch
   nothing else, so nothing below can shorten a quarantine.
2. **Unjudgeable: no baseline, or `e1 != e0`.** Set
   `baseline = (sent_at_issue, e1, a1)` and return `false`. No credit, and
   strikes are not touched. See §4.1 for why this is not a pass.
3. `ds = sent_at_issue - s0` and `da = a1 - a0`, both wrapping.
4. **`ds < MIN_SAMPLE`** (16): too little was sent to judge. Pass and **keep**
   the baseline, so sends accumulate across rounds. Strikes untouched.
5. **`da * DELIVERY_DEN >= ds * DELIVERY_NUM`**: a judged pass. Re-baseline,
   clear the alarm, and count it toward forgiveness (§4.5). Frames tagged
   before one issue can land after that round's answer, so `da` can exceed `ds`
   by a few. This branch takes that as a pass.
6. Otherwise, a **judged failure**. Re-baseline at this response, so the failed
   window is charged once and judging starts afresh. Raise the alarm, add a
   strike, and start the quarantine (§4.5). Return `false`, unless the
   neighbour is a sole path (§4.6).

`DELIVERY_FLOOR = DELIVERY_NUM / DELIVERY_DEN = 1/4`. The floor is chosen to
catch a blackhole, not to grade a link. Test 14 can lower it, but not raise it.

A failed check does not clear the existing proof. It refuses to renew it, so
the proof lapses after `MAX_MISSED_PROOFS` intervals as any unanswered proof
does. That keeps the routing engine's behaviour unchanged. §9.2 offers the
faster alternative.

### 4.5 Quarantine and forgiveness

After a failure (step 6), nothing more is sent to the neighbour, so a check
without a quarantine would soon read `ds < MIN_SAMPLE`, pass under step 4, and
hand the wormhole the route back.

A failure sets `strikes = min(strikes + 1, 6)` and
`quarantine_until = now + QUARANTINE_BASE << (strikes - 1)`. `QUARANTINE_BASE`
is 10 seed intervals, so the quarantine runs 10, 20, 40, … up to 320.

**Strikes are forgiven slowly, not cleared by one pass.** A clean
re-proof after one failure is just what an alternating attacker would show, so
clearing strikes on it would let her serve the shortest quarantine forever.
Instead, `strikes` drops by one after `FORGIVE_AFTER = 8` consecutive judged
passes (step 5; steps 2 and 4 do not count), or after
`QUARANTINE_BASE << 5` (320 seed intervals) with no failure. A failure resets
`clean_rounds`.

**The bound, stated against the attacker's best strategy.** Let `W` be the
blackholed stretch of one attempt: the route comes back, one round goes by
under step 2 or 4, the next round is judged and fails, and the proof lapses
`MAX_MISSED_PROOFS` intervals after its last renewal. `W` is about 3 to 4 seed
intervals, and test 12 measures it.

- **Constant blackhole:** strikes climb to the cap. In steady state she gets
  `W` out of every `W + 320` intervals, about 1%.
- **Alternating:** to keep the quarantine short she has to carry at least the
  floor through 8 judged windows for each strike she wants forgiven. Her best
  cycle is strikes 1 → 0 → 1: 8 judged windows carried at ≥ 1/4, then `W`
  blackholed, then a 10-interval quarantine. That is about `W` blackholed out
  of every `18 + W` intervals, about 15%, and in the other 8 she is a working
  (if poor) route. Letting strikes climb instead only lengthens the
  quarantine, so this is the worst case.
- **Grey hole:** carry exactly the floor for ever. She keeps the route at 25%
  delivery. That is the floor's stated bound, and test 13 records it.

An honest neighbour that went through one bad burst loses its proof once, for
10 intervals. The route uses the alternative meanwhile, and the alarm says why.
It is back to zero strikes after 8 judged clean rounds.

### 4.6 A sole path is alarmed, not quarantined

**Replaced as built (§11.1):** there is no `is_sole_path`. A refused neighbour
always stays usable, as a last resort.

With proof required, an unproven path is not selectable
(`libs/batman/src/lib.rs:705`). Quarantining a lossy neighbour that is the
*only* next hop toward some originator therefore cuts off everything behind it
for 10 to 320 intervals. That is a large cost for an honest bridge, and against
an attacker it buys nothing: when her tunnel is the only path, refusing it
moves delivery from about 0 to exactly 0.

**Policy:** if `neighbor` is the only non-stale path, proven or not, toward any
originator, a judged failure raises the alarm and counts the strike, but still
returns `true` and sets no quarantine. As soon as an alternative path is heard,
the next failure is enforced as usual. Counting alternatives whatever their
proof state keeps the wormhole case enforced: `field` hears `hq` through `r3`
as well as through the tunnel.

This needs a read the auth module cannot make for itself. It takes a new
read-only `BatmanEngine::is_sole_path(now, neighbor) -> bool`, about 15 lines
in `libs/batman` (out of lane, listed in the PR). `CentralRouter` passes the
answer into `verify_challenge_response` at its one call site
(`libs/wayfinder/src/lib.rs:1918`). The engine's selection, scheduling and
backoff stay as they are.

The residual: an attacker who can stop the honest path being *heard* at all
(by jamming it, say) makes her tunnel the sole path and keeps it. She was
already denying service by then, and the alarm stays raised.

### 4.7 What it costs in latency

There are three places latency could grow. This is the cost in each one.

- **Data frames: no added wait, airtime or bytes.** No data frame is held,
  acknowledged, retried or enlarged. The check works only on the counts the
  next proof response carries. Each directed frame adds one table update: a
  lookup in the ledger (at most `MAX_NEIGHBOR_KEYS` rows, matched on `Mac`) and
  a `u32` increment. `sent` is updated in `plan_dispatch` after the targets are
  known, and `accepted` in `verify_directed` next to the `recv_counters` lookup
  that function already makes. Neither path allocates. The implementation PR
  records `just bench-against main` for the full `push_rx`/`tick`/`poll_egress`
  cycle and keeps `just bench-alloc` green. If the dispatch cycle slows by more
  than the bench's noise, the PR caches the row index in the route entry
  instead of scanning.
- **Proof rounds: 8 more bytes in one frame per neighbour per proof interval.**
  The response goes from 42 to 50 bytes with its trailer. That still fits in
  one `rylr998` fragment (164 bytes). On a raw LoRa PHY at 125 kHz, the 8 bytes
  add about 12 ms of airtime at SF7 and about 0.3 s at SF12. The PR records the
  fragment count on each medium next to today's (design 27's
  fragment-count tests). Only proof traffic pays this, and only once per
  neighbour per proof interval. Data traffic does not pay it.
- **Cold start: one extra proof round per node, not per hop.** The first
  response from a neighbour anchors the baseline and earns no credit (§4.4,
  step 2). The neighbour is retried at the backoff floor, which is the smallest
  `i_min` (1 s by default, `TrickleConfig::default_i_min_ms`), and the second
  response passes under step 4. Every node proves its own neighbours at the
  same time as all the others. So a route across `k` hops becomes selectable
  about one `i_min` later than it does today, not `k` of them. The same applies
  after a responder restarts. Test 16 measures it, and §9.3 offers a way to
  remove it.

What does get longer on purpose is the time a struck neighbour stays
unselectable (§4.5). That time is spent on the alternative path, so traffic
still flows through it. On a sole path, §4.6 drops the quarantine for exactly
this reason.

## 5. Correctness and edge cases

### 5.1 What the counts can and cannot be made to say

- `accepted` counts only tag-verified, replay-accepted `Tag` frames. A replayed
  or forged data frame does not move it, and neither does a late proof
  response.
- The reported epoch and count are under the response tag, and the response is
  bound to a fresh nonce. An old response replayed fails the nonce check, as
  today.
- `sent` is local and counts only committed frames. The attacker cannot move
  it except by making this node send *more*, which only raises the bar.
- She can stop `accepted` moving on an honest link, by jamming its data. §11.5
  says what that buys her.
- Wrapping `u32` arithmetic stays correct as long as fewer than 2^31 frames go
  out between two proofs.

### 5.2 Restarts, re-caching and eviction

- **The responder restarts**, or evicts the challenger's row: it reports a new
  epoch, and step 2 anchors without credit. The existing proof survives that
  one round. #155's replay re-anchor is unaffected, since it runs on the
  counter and not on these counts.
- **The challenger restarts:** its ledger is empty, and step 2 anchors. One
  extra round, as on any cold start.
- **The same identity is re-cached** (renewal, re-flooded OGM, a
  `cache_neighbor` slot-0 overwrite): nothing happens to the row. Re-caching is
  no longer a way to reset the check, and test 8 pins that.
- **Ledger churn**, honest or forced by tunnelling genuine far-away OGMs: it can
  evict only rows without strikes or quarantine. The evicted peer's next proof
  anchors without credit, so churn costs honest peers an occasional refused
  round, which `MAX_MISSED_PROOFS` absorbs, and gains the attacker nothing
  (§4.1).

### 5.3 Detection time

When the wormhole opens, `field` has never proven `hq`. The first response
anchors without credit (step 2), and `field` retries at `i_min`. The second has
`ds = 0` and passes under step 4, so the route moves. The next round with
`ds >= MIN_SAMPLE` is judged and fails. The proof then lapses
`MAX_MISSED_PROOFS` intervals after its last renewal. So the first attempt is
blackholed for about `W` intervals, and later ones are bounded by §4.5. Today
the blackhole lasts as long as the attacker wants.

### 5.4 Tests (red first)

Unit tests in `auth/proof.rs`:

1. A response whose count shows `>= 1/4` of the frames sent since the baseline
   passes and re-baselines.
2. A count below the floor fails, raises `NextHopNotDelivering`, and refuses
   that neighbour until `quarantine_until`, including through a step-2 anchor.
3. With fewer than `MIN_SAMPLE` sent, the response passes and the baseline is
   kept, and sends accumulate into the next round.
4. A count or epoch tampered with on the wire fails the tag.
5. A responder that restarted (new epoch, count above the old baseline) anchors
   without credit, and the next round is judged against the new anchor.
6. Quarantine doubles per strike and stops at the cap. One judged pass does
   **not** clear strikes. Eight do, one strike at a time. Step-4 passes do not
   count toward that.
7. A first proof earns no credit, and the second is not judged unless
   `MIN_SAMPLE` was sent.
8. **Re-cache between two proofs:** proof, `MIN_SAMPLE` frames sent and none
    accepted, a verified OGM from the same identity re-caching the neighbour
    (and, separately, a slot-0 overwrite and re-admission), then a proof. The
    second proof is judged and fails.
9. A ledger full of struck rows refuses a new row and counts
    `delivery_ledger_full`. A full ledger with a clean row evicts the
    least-recently-used clean row.
10. `sent` is not bumped for a directed frame `plan_dispatch` drops on the
    transmit gate or for no route (a driver-core test).
11. A sole-path neighbour failing the check raises the alarm, counts a strike,
    and is still credited. Once an alternative path exists, the next failure is
    enforced.

Sim tests:

12. `attack_wormhole_blackhole` flips to `HELD`. The finding must show the
   check as the cause: the route leaves `hq`, and the alarm names `hq`. It
   reports `W` and the delivery across the after-window. Once 13-16 are
   recorded, the baseline in `test_red_team.py` and design 09's residual
   paragraph change in the same PR.
13. A new case, `attack_wormhole_greyhole`, with three attackers: one carrying a
   constant fraction `f` of the data (0.1 and 0.3), and one **alternating**
   (carry every frame for 8 judged windows, then blackhole, repeated). It
   records the delivery each holds the route at. The constant and alternating
   bounds of §4.5 are checked against it, and the measured numbers replace
   them in the doc if they differ.
14. **False positives with an alternative:** an honest chain with a lossy
    direct link (loss 0, 30, 50 and 70%, seeds 0-9), run under main and under
    the change. It counts next-hop changes and delivery. The floor stays at 1/4
    only if there is no extra churn at 50% loss or below. Otherwise the PR
    lowers the floor to the largest value that meets that.
15. **False positives on a sole path:** a lossy bridge with no alternative
    (same loss levels and seeds). Reachability of the far side must match main
    exactly, which is §4.6's claim. The alarm is expected above the floor's
    loss and is recorded, not failed on.
16. **Cold-start cost:** time to first selectable route on a fresh mesh (a
    1-hop and a 4-hop chain, seeds 0-9), under main and under the change. The
    expected extra cost is about one `i_min` *whatever the hop count* (§4.7).
    The test fails if the 4-hop extra cost exceeds twice the 1-hop one, and the
    PR records both numbers. The same test runs a steady flow and records
    end-to-end packet latency under main and under the change. That latency
    must not change beyond seed noise.
17. `test_wormhole.py`, and the honest wormhole that carries everything, are
    unchanged. A tunnel that carries data is still a working route.

## 6. Observability

- **`AlarmKind::NextHopNotDelivering`**, with `Subject::Node` (the neighbour). It is
  raised on a judged failure and cleared on the next judged pass. #160
  covers the dashboards' naming.
- **`delivery_ledger_full`**, a saturating counter of rows refused because every
  ledger row was protected (§4.1), with the ledger's occupancy as a
  `TableOccupancy` gauge.
- Each failure gets one `debug!` (it is paced by our own challenge cadence and
  cannot be reached by an outsider). It names the neighbour, `ds` and `da`, and
  nothing else.
- Per-neighbour `sent`/`accepted`, strikes and the last judged ratio are exposed in the
  security view (`add-metric`), because an app wants to know which neighbour is
  dropping its traffic. That signal is also the per-hop half of roadmap 2.1.

## 7. How this fits with roadmap 2.1 and design 27

- **2.1** (ml lane) is an end-to-end delivery signal. It needs acknowledgements
  from the destination and it catches an insider grey hole. This design is a
  per-hop count authenticated by the pairwise key, and it costs 8 bytes once
  per proof round. This design closes the outsider case now, and 2.1 can use
  its counts as a feature. The two do not compete.
- **Design 27** encrypts the header, so a tunnel can no longer classify frames
  by sub-type. Length and timing still classify them, though: an OGM is
  periodic and has a fixed size. So the delivery check stays needed after 27
  ships.

## 8. Alternatives considered

- **A. Accept and document.** This means correcting design 09's argument and
  stating the limit. It costs nothing and leaves a free, silent, unbounded
  blackhole open to any attacker with two radios. Rejected, because the
  premise design 09 gave for accepting it is false.
- **B. A response-time bound** (distance bounding with a coarse clock). A relay
  that stores and forwards adds at least one airtime in each direction. But a
  response's own latency is dominated by the transmit gate and duty-cycle
  queueing, which runs to seconds on LoRa, and a cut-through relay or a fast
  IP link adds almost nothing. VPN links (`UdpMulti`) have honest round trips
  of hundreds of ms. Rejected: too fragile to set, and easy to evade.
- **C. Prove each data frame**, for example with per-frame acks from the next
  hop. That is airtime per frame on a duty-cycled medium. Rejected: the
  per-round count is enough to bound the attacker, at 8 bytes per round.
- **D. A deliberately lossy probe**, with test data sent through the candidate
  next hop. It is classifiable unless it looks exactly like real data, and if it
  does, it is real data. Subsumed by counting the real data.
- **E. Wait for 2.1.** 2.1 is not designed yet, it is in another lane, and the
  per-hop count is cheaper and authenticated. See §7.

## 9. Decisions for Ben

1. **Wire compatibility.** The response body changes length, so an old node
   that challenges a new one fails the proof, and the reverse fails as well.
   **Recommendation:** no `BATMAN_VERSION` bump. Upgrade in lockstep, since
   every node builds from this tree and no fleet runs outside the lab. A
   version bump would drop *all* frames between mixed nodes, which is worse
   than dropping one proof. The alternative is a new sub-type
   (`NextHopResponseV2`) that a challenger accepts alongside the old one for
   one release, at about 20 lines of dual handling.
2. **Active demotion.** Should a failed check clear the proof at once (a new
   `BatmanEngine::note_disproven`, a few lines in the routing lane), instead of
   letting it lapse after `MAX_MISSED_PROOFS` intervals? That would cut the
   first blackholed window from about 3 intervals to about 1.
   **Recommendation:** not in the first PR. Keep the routing engine's
   behaviour as it is, measure `W` in test 12, and file the routing half only
   if it proves too long.

3. **Cold-start credit.** Should a neighbour's *first* proof (no ledger row
   at the challenger yet) earn credit as it does today, instead of only
   anchoring? That would remove §4.7's one-`i_min` cold-start cost. Step 2
   would then deny credit only when a row already exists and the responder's
   epoch changed. The cost is that an attacker who can evict the challenger's
   clean row for her neighbour before every judged round gets a fresh
   first-contact pass each time. That means touching `MAX_NEIGHBOR_KEYS` other
   neighbour rows within one proof interval (64 on the host profile, 8 on the
   tiny one), by tunnelling that many distinct genuine originators' OGMs into
   range. Struck and quarantined rows are never evicted, so this does not
   shorten a quarantine. It only delays the first judged failure.
   **Recommendation:** keep the anchor without credit, as written. The cost
   is one `i_min` once per neighbour, and test 16 bounds it. Switch to
   first-contact credit if test 16 shows a larger cost than §4.7 predicts, or
   if you judge one second at cold start worth more than the tiny profile's
   8-row eviction margin.

## 10. Key file map

- `libs/wayfinder/src/auth/mod.rs`: `DeliveryRow` and the `delivery` ledger on
  `OgmAuth`, next to `recv_counters`. `NeighborKeys` (`:546`) is **not**
  changed.
- `libs/wayfinder/src/auth/mod.rs:582`: `OutstandingChallenge` gains
  `sent_at_issue`.
- `libs/wayfinder/src/auth/pairwise.rs:226`: `verify_directed` bumps
  `accepted` on its `Accepted` arm only. `accept_recv_counter_windowed` and
  `spend_late_counter` are unchanged.
- `libs/wayfinder/src/auth/pairwise.rs`: a new `note_directed_sent(dst)`, which
  bumps `sent`. `tag_directed` does not.
- `libs/wayfinder-driver-core/src/lib.rs:517`, `:1453`: `tag_directed_into`
  returns the form it applied, and `plan_dispatch` calls `note_directed_sent`
  once the targets are non-empty (out of lane).
- `libs/wayfinder/src/auth/proof.rs:132`, `:151` and `:278`:
  `answer_challenge`, `verify_challenge_response` and the frame builder. These
  hold the body layout, the tag over `nonce || epoch || count`, and the check.
- `libs/batman/src/engine.rs`: `note_refused` and `rank`, in place of the
  `is_sole_path` planned here (§11.1, out of lane).
- `libs/batman/src/wire.rs:850`: the doc comment of
  `BatmanNextHopResponsePacket` (the body layout). It is out of lane and only a
  comment.
- `libs/wayfinder-alarm/src/lib.rs`: `AlarmKind::NextHopNotDelivering`.
- `libs/wayfinder/fuzz/fuzz_targets`: a sibling of `verify_ogm` for the response
  body, a new parser of remote input.
- `sim/scenarios/red_team.py` and `sim/tests/test_red_team.py`: tests 12-17.
- `docs/design/implemented/09-mesh-auth-gaps.md:447`: a note pointing here
  (not a rewrite).

## 11. As built, and what it measured

### 11.1 Differences from the design

- **Only data frames count** (§4.2): `Unicast`, its two tracked forms, and
  `Mcast` with a pairwise tag. The design counted every tagged frame, which
  includes the challenge and pings. A tunnel carries those, so they would hide
  the loss: with three data frames a round, the one challenge is a quarter of
  the total and passes the floor.
- **A refused neighbour stays usable, as a last resort** (this replaces §4.6 and
  step 1 of §4.4). It is still proven. The engine ranks it behind every route in
  good order, whatever their TQ, and offers its route to others at TQ 0, as it
  does for a next hop that missed its keep-alives (#586).

  §4.6 asked instead whether the neighbour was the only way, and refused it
  outright if not. Review found three cases where that question gets the wrong
  answer:
  - *A neighbour that never hears this node* counted as another way for good, so
    a node refused its one working link.
  - *A tunnel could pose as the only way.* While `field` offered the tunnel's
    route as a good one, `r3` routed to `hq` through `field`, and a node offers
    nothing to the one it routes through. So `field` heard of `hq` from the
    tunnel only, and kept it. It took four repeated members, or one if the
    tunnel withheld other nodes' adverts.
  - *Two nodes that share a relay* hear each other through it. So neither saw
    the relay as its only way. One 30 s outage made both refuse it, and in 5 of
    20 runs a node had no route for up to 275 s.

  Now nothing has to answer it. Where another way exists the traffic takes it,
  and where none does the refused neighbour carries what it can. TQ 0 is what
  sends `r3` back to its own way, which it then offers to `field`.
- **A route offered as a last resort ranks behind a refused neighbour.** Say `a`
  refuses its only next hop, and offers the route at TQ 0. Its neighbours `w`
  and `x` pass that on to each other and back to `a`. If `a` took it, the data
  would go round `a`, `w`, `x`, and since no offer can go below 0, nothing would
  end that. The same goes for a path that is late.

  TQ 0 alone does not show which it is, because a path of 26 hops or more reads
  0 as well. **The hops tell them apart**: each takes 10 off the TQ, so TQ 0
  after fewer than 26 means that a node on the way gave the route up. A long
  path does take over from a refused neighbour. The hops are read from the
  advert's TTL, which no signature covers, like the TQ itself.
- **A refused neighbour's advert is passed on at TQ 0**, even while this node
  uses another route. That route's TQ belongs to an older advert. Under the new
  number, three nodes that all refused their one relay handed it round in a
  circle, 10 lower each time, with their data behind it.
- **A full ledger can give up a struck row** once that row's refusal is over
  (§4.1 never did). Enough failing neighbours to fill it would otherwise shut an
  honest one out until strikes are forgotten, up to 640 intervals. It now waits
  for the first refusal to end. The row given up loses its strikes, so on an
  8-slot board an attacker who repeats more than 8 members serves shorter
  refusals. Not measured on such a board.
- **Time out of reach counts toward a refusal** (§4.5). A neighbour that
  answered nothing for longer than a proof lasts has been off the route since
  the proof lapsed, so its refusal counts from then. It still gets the strike.
  Without this, a refusal starts when an honest link is good again. A tunnel
  gains nothing by falling silent on purpose: it is off the route for as long,
  with the same strike (§11.2).
- **A failed check still moves the proof** to the interface the answer came in
  on, since the neighbour is still proven. One with two links that loses one
  answers over the other, and fails for what the dead link lost. Traffic then
  leaves the dead link at once.
- **A full ledger first gives up the row of a neighbour whose key is no longer
  cached** (§4.1). There are as many rows as keys, so a row in use is safe. By
  plain least-recently-used, a board with 8 slots and a changing cache would
  keep losing the rows of neighbours it routes through, and a neighbour whose
  row is new each round is never credited.
- **All strikes go after 640 intervals without a failure**, in place of one
  after 320 (§4.5). It needs one timestamp rather than two. Waiting that long to
  start afresh gains an attacker less than §4.5's alternating bound.
- `sent_at_issue` is kept in the ledger row (`asked`), not beside the nonce, so
  a row made afresh between the challenge and its answer starts whole.
- A row is 60 B: 28 B more than §4.3 left it. On the WL55 the deepest stack
  chain goes from 16,060 to 16,276 B (49% of the region, limit 60%).

### 11.2 The attacks

All on the four-hop chain of §1, in `sim/scenarios/red_team.py`, 300 s, seeds
0-9. Before the check, delivery during the attack was 0%. "At the end" is the
last quarter of the run.

| the tunnel carries | members repeated | holds the route | delivery | at the end |
|---|---|---|---|---|
| no data | 1 | 3-6% of the time, 4.8 s at most at once | 94-97% | 94-100% |
| no data | 4 | 11-14% | 86-89% | 94-100% |
| no data | 6 | 12-16% | 84-88% | 94-100% |
| no data | 8 | 14-17%, 10.5 s at most at once | 83-86% | 100% |
| no data, and no adverts of other nodes | 1 | 3-5% | 95-97% | 95-100% |
| the same, with 32 honest hops | 1 | 4-5%, 11.5 s at most at once | 95-96% | 99% (2 seeds) |
| the same, with 4 | 4, 6, 8 | 8-11% | 89-91% | 100% |
| 10% of the data | 1 | 3-6% | 95-97% | 95-100% |
| 30% of the data | 1 | 100% | 30% | 30% |
| all, then none, in turns | 1 | 21-41%, carrying honestly for most of it | 92-96% | 92-100% |
| no data, then answers nothing for 26 s | 1 | 8% | 88-89% | 99-100% |
| the same | 6 | 15-20% | 79-83% | 82-91% |

**Each repeated member costs a few tries**, since each is a neighbour of its own
and is caught on its own. That is why delivery falls with their number, and why
the end of the run matters: the refusals have grown long by then.

The 30% row is the floor's stated limit. The simulator's adverts are at most 2 s
apart. **At the default 32 s** (one hour, 2 frames/s, 6 seeds) one capture lasts
up to 63 s, and 95-97% is delivered. With six repeated members it is up to 73 s,
and 90-92%.

**A tunnel keeps the route if the honest way reads TQ 0 after few hops.** That
happens where a link is so poor that its quality, out of 255, is under 10 for
each hop behind it. With a quality of 20 on the link furthest away, 0.3% is
delivered, and the same before the last round of changes. It looks exactly like
a route given up, so telling the two apart needs a mark on the wire (wf-rjwp).

**One who forges adverts can do the same.** The tunnel here only repeats frames.
An outsider can also send `hq`'s genuine advert as if from `r3`, ahead of `r3`,
with a TQ of 0 or naming `field` as `r3`'s next hop. The honest way then looks
given up, or is gone. This is by reasoning and not measured. It is not new: the
TQ and the sender of an advert were never signed (design 09).

A slow flow is caught later: nothing is judged before 16 data frames are sent.
At 1 frame/s instead of 10, delivery over 600 s is 86%.

### 11.3 What it costs an honest mesh

10 frames/s for 300 s unless noted, adverts at most 2 s apart unless noted, 20
seeds a row. `main` is `032c8817`. "Sent" is how many times each packet went on
the air, over all hops, which is what shows a loop. Errors are standard errors
of the mean, for each side.

**Outages on the only way out cost nothing.** The links are perfect when up.
"Before" is this change one round earlier, at `32bdcfa7`.

| links | delivery: `main` / before / now | sent: `main` / before / now |
|---|---|---|
| three nodes hear each other, one has the only way on; down 5 s in 60 | 90.4 / 80.7 / 90.3% | 2.56 / 5.85 / 2.55 |
| the same, 70% loss | 6.9 / 6.7 / 7.5% (± 0.6) | 0.77 / 2.44 / 0.79 |
| two nodes share the only relay; its links down 5 s in 60 | 90.6 / 66.0 / 90.4% | 1.90 / 1.43 / 1.91 |
| three nodes share it | 91.2 / 68.5 / 91.3% | 2.14 / 12.79 / 2.39 |
| two nodes; down 30 s once in 900 s, adverts up to 32 s apart | 96.7 / 89.0 / 96.7% | 1.97 / 1.82 / 1.97 |

In the last row, the longest time without a route was 275 s before, and is 0 now.

**A dense mesh loses nothing we could measure in delivery.** 16 radios at random
places on one shared channel, 15 of them sending 1 frame/s to the same one. The
chance that a frame arrives falls with distance. Errors here are of the paired
difference.

| what the signal reads | adverts at most | all flows: `main` → check | worst flow of each run | no route, worst node | sent |
|---|---|---|---|---|---|
| perfect | 2 s | 56.8% → 57.3% (± 0.3) | 18.6% → 19.1% (± 0.8) | 32.0% → 31.4% (± 1.1) | 1.83 → 1.87 |
| perfect | 8 s | 56.9% → 56.3% (± 0.4) | 18.4% → 16.8% (± 1.2) | 29.6% → 32.1% (± 2.4) | 1.79 → 1.82 |
| the true loss | 2 s | 63.0% → 63.3% (± 0.2) | 21.5% → 20.9% (± 0.9) | 29.5% → 33.8% (± 2.0) | 2.22 → 2.25 |
| the true loss | 8 s | 63.5% → 63.2% (± 0.3) | 21.8% → 20.9% (± 1.0) | 30.4% → 34.0% (± 2.2) | 2.16 → 2.23 |

The radios lie further apart than in the earlier rounds of this PR, so the
levels do not compare with those. In some runs one radio is out of reach of all
others, with and without the check. Where the signal reads the true loss, the
worst node is without a route for about 4 points more of the time.

**Steady random loss costs nothing, or about 2 points with six poor ways out.**
The signal reads perfect, so only loss moves the route.

| links | loss | no route: `main` → check | delivery: `main` → check |
|---|---|---|---|
| lossy direct link, clean detour | 50% | 0% → 0% | 68.5% → 69.9% (± 1.0, 0.7) |
| the same | 70% | 0% → 0% | 84.5% → 90.0% (± 0.9, 0.6) |
| one lossy link, no other way | 50% | 28.5% → 30.5% | 34.4% → 33.5% (± 0.8, 0.7) |
| the same | 70% | 70.0% → 69.6% | 8.4% → 8.4% (± 0.4, 0.5) |
| two lossy links, no other way | 50% | 8.3% → 9.4% | 45.4% → 45.2% (± 0.3, 0.5) |
| the same | 60% | 28.5% → 30.3% | 27.5% → 27.1% (± 0.4, 0.5) |
| the same | 70% | 52.2% → 50.2% | 13.7% → 14.6% (± 0.5, 0.5) |
| **six lossy links, no other way** | 70% | 21.0% → 25.4% | **23.7% → 22.0%** (± 0.4, 0.4) |
| four, and a neighbour that leads nowhere | 70% | 29.3% → 30.0% | 21.0% → 20.8% (± 0.5, 0.6) |
| one lossy link, and a neighbour that never hears us (600 s) | 50% | 28.9% → 28.1% | 34.8% → 35.4% (± 0.5, 0.6) |
| the same | 70% | 71.3% → 73.4% | 8.2% → 7.7% (± 0.3, 0.3) |

**A good link that drops out and returns costs delivery where the other way is
poor.** The first answer of a neighbour that is back reports everything lost
while it was away. That looks the same as a tunnel that swallowed it, so it is a
strike, and the traffic stays on the detour until the refusal ends.

| links | adverts at most | no route: `main` → check | delivery: `main` → check |
|---|---|---|---|
| a node moves between two relays, 20 s at each | 2 s | 0% → 0% | 87.4% → 88.1% |
| the same, 40 s at each | 2 s | 0% → 0% | 95.2% → 94.9% |
| the same, 60 s at each | 8 s | 0% → 0% | 86.0% → 83.5% |
| direct link down 10 s in 120; detour loses 50% a hop | 2 s | 1.5% → 1.4% | 93.3% → 90.7% |
| down 20 s in 60; same detour | 2 s | 12.1% → 14.4% | 68.1% → 66.8% |
| **the same** | 8 s | 2.1% → 2.4% | **62.0% → 51.8%** (± 0.2, 1.6) |
| down 20 s in 60; detour loses 20% a hop | 2 s | 0.3% → 0.1% | 84.1% → 83.4% |
| down 60 s in 900 for 2,700 s; detour loses 50% a hop | 32 s | 0% → 0% | 93.1% → 88.7% (± 0, 1.0) |

The alarm also names the honest neighbour until data arrives again.

**A link offered far more than it carries is refused.** With two ways out, each
carrying 10 frames/s, a flow of 60 frames/s had its honest next hop named in the
alarm at the end of all 10 runs, and none at 20 frames/s. Delivery was 13.9%
against 14.5% on `main`: the link was full either way.

**A neighbour with two links that loses one** has at most one proof interval of
data sent into the dead link: 60 frames at two a second, where it was 186
without the move of §11.1 (eight moments of failure, 32 s adverts, one run each).
The neighbour is still refused if under a quarter of the interval's data arrived,
so its traffic then takes the other way round for the length of a refusal,
although its second link works.

**Recommendation: accept this cost.** To let a returning neighbour off, the node
would have to let off a tunnel that goes silent too, which would then hold the
route for about three intervals in every five (by reasoning, not measured).

The overload figures above and the points below were measured before the
changes to §4.6, and not again.

- **Test 14 passes, so the floor stays at 1/4.** With a detour, next-hop changes
  at 50% loss were 33.4 a run on `main` and 34.4 with the check (standard error
  0.65), and at 30% loss 21.2 and 21.2 (measured before the changes for outages).
- **Test 15 passes.** The runs do not match frame for frame, because the
  extra proof round moves every later random draw, so the claim is on the mean.
- **Test 16 passes.** From cold, the first route takes 0.2 s longer over one hop
  (0.31 → 0.51 s) and 0.27 s over four (0.57 → 0.84 s), with `i_min` at 0.2 s.
  Packet latency is unchanged (51 and 113 ms, median).
- By chance alone, a link that loses half fails about one judged window of 20
  frames in 170 (binomial, not measured).
- On signed random fields of 8 to 14 radios (20 seeds, 180 s), the ml-engineer
  measured an average of 0.1 ± 0.2 points better with nothing moving, 0.6 ± 0.3
  worse with half moving and 0.4 ± 0.4 worse with all moving. That was before
  the changes for outages.

**Not measured:** LoRa and real boards.

### 11.4 An insider

A captured member that drops data after accepting it passes this check, as §2
says. The simulator's insider needed one change to keep showing that: it runs an
unmodified router, which noticed that *its* next hop received nothing, refused
it, and so gave the route up. Real firmware would not report on itself, so the
simulated one now takes back the frames it drops
(`OgmAuth::void_directed_sent`).

### 11.5 What a jammer gains

A jammer with no key can now make a node refuse an honest neighbour. She jams
the data on that link for one judged round, 16 frames or more, and lets the
proof through. Before the check, the harm ended with the jamming. Now, if the
node has another proven way, it refuses the neighbour for 10 intervals, and
twice as long each time she repeats it, up to 320: **5 minutes to 2.8 hours at
the default 32 s**. The alarm names the honest neighbour.

Traffic takes the other way meanwhile, so what she gains is a longer or poorer
route and not a cut: a refused neighbour still carries what has no other way.
The outage rows of §11.3 where two or three nodes share a relay are that case,
since a jammed round and an outage look the same to the check. This is the price
of refusing on evidence that an outsider can cause, and it is the same evidence
a tunnel gives.
