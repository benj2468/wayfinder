# 36 — A next-hop proof that acknowledges delivery

**Status:** Proposed. For #121. Awaiting Ben's decision on §9 before any code.

**Scope:** `libs/wayfinder/src/auth/` (`proof.rs`, `pairwise.rs`, `mod.rs`): the
next-hop proof response and per-neighbour delivery counts. Also
`libs/wayfinder-alarm` (one new `AlarmKind`) and `sim/scenarios/red_team.py`.
The `NextHopResponse` body grows by 4 bytes; its header and every other frame
are unchanged. **Not touched:** `libs/batman`'s selection, scheduling and
backoff, the OGM, the directed trailer, and the `LinkT`/`FrameIo` surface.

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

After this change she has two choices. She can carry at least
`DELIVERY_FLOOR` of the directed frames, which makes her a lossy working
route. Or she can lose the route, after one blackholed window (§5.3) followed
by a quarantine that doubles each time she tries again (§4.4). In both cases
the alarm in §6 is raised, so silence is no longer one of her options.

## 4. Design

### 4.1 Two counts per neighbour

These are added to `NeighborKeys` (`auth/mod.rs:546`), so they live and die with
the cached key:

- `sent: u32`, a wrapping count of directed frames this node tagged for that
  neighbour. It is bumped in `tag_directed` (`auth/pairwise.rs:116`), which
  already receives `dst`.
- `accepted: u32`, a wrapping count of directed frames from that neighbour
  whose tag verified and whose counter the replay window accepted. It is bumped
  where `accept_recv_counter_windowed` returns `Accepted`.

Both count **every** directed sub-type, not only `Unicast`, so the two sides
agree without classifying anything. The control frames a tunnel would pass
(one challenge per round, and occasional renewals) are a handful per window.
Data, when there is any, outnumbers them by orders of magnitude, and with no
data the sample rule in §4.3 applies.

The proof baseline is added beside the counts:
`baseline: Option<(sent, peer_accepted)>`, the pair recorded at the last proof
that passed the check. It is `None` until the first proof.

### 4.2 Wire: the response carries the responder's count

`NextHopResponse` (`libs/batman/src/wire.rs:855`) keeps its 2-byte header.
Today its body is the 16-byte tag. It becomes:

```
[ accepted_from_challenger: u32 LE ][ tag: 16 ]
```

with

```
tag = frame_tag(pairwise_key, 0, resp_context(responder_mac), nonce || accepted_le)
```

The count is covered by the same tag as the nonce, so a keyless relay cannot
raise it. The response grows from 18 to 22 bytes, plus the directed trailer.
`answer_challenge` reads `accepted` from the challenger's `NeighborKeys` entry,
which it already looks up through `live_neighbor`.

`OutstandingChallenge` (`auth/mod.rs:582`) gains `sent_at_issue: u32`: the
challenger's `sent` for that neighbour when the nonce went out.

### 4.3 The check, in `verify_challenge_response`

It runs after the tag verifies, with `(s0, a0) = baseline` and `a1` the
reported count:

1. **No baseline** (first proof of this neighbour, or its key was re-cached):
   pass, and set `baseline = (sent_at_issue, a1)`.
2. `ds = sent_at_issue - s0` and `da = a1 - a0`, both wrapping.
3. **`da > ds + SLACK`**: the peer acknowledges more than was sent, which a
   restarted responder whose count began again from 0 produces. Pass and
   re-baseline. An attacker cannot reach this branch, because the count is
   under the tag. (`SLACK = 8` covers frames tagged before an earlier issue
   that arrived after that round's answer.)
4. **`ds < MIN_SAMPLE`** (16): too little was sent to judge. Pass and
   **keep** the baseline, so that sends accumulate across rounds.
5. **`da * DELIVERY_DEN >= ds * DELIVERY_NUM`**: pass and re-baseline.
6. Otherwise **fail**. Return `false`, keep the baseline, raise the alarm, and
   start the quarantine (§4.4).

`DELIVERY_FLOOR = DELIVERY_NUM / DELIVERY_DEN = 1/4`. The floor is chosen to
catch a blackhole, not to grade a link. An honest link that loses three
quarters of its unicast is not one BATMAN would pick over a neighbour with
another path. Where that link is the *only* path, the quarantine does cost
something, and §5.4 measures how much before the floor is fixed.

A failed check does not clear the existing proof. It refuses to renew it, so
the proof lapses after `MAX_MISSED_PROOFS` intervals
(`libs/batman/src/lib.rs:106`) as any unanswered proof does. That keeps the
whole change inside `auth/`. §9.2 offers the faster alternative, which needs
`libs/batman`.

### 4.4 Quarantine

After step 6 fails, nothing more is sent to the neighbour, so `ds` stays below
`MIN_SAMPLE`, step 4 passes, and the wormhole wins the route back. Left alone,
that loop would blackhole about three intervals in every few.

So a failure sets `quarantine_until = now + QUARANTINE_BASE << strikes`, where
`strikes` counts failures and is capped at `QUARANTINE_MAX_SHIFT`.
`QUARANTINE_BASE` is 10 seed intervals and the cap is 2^5. Until then,
`verify_challenge_response` returns `false` for that neighbour before looking at
the tag. Once the quarantine ends, the baseline resets to `None`. A passing
check under step 5 clears `strikes`. The challenge backoff in `libs/batman`
already stops a refused neighbour from being challenged at full rate.

Under a persistent wormhole, the blackholed fraction falls with each strike:
about 3 intervals out of 13, then 3 of 23, and so on down to 3 of 323. An
honest neighbour that went through one bad burst loses its proof once, for 10
intervals. The route uses the honest alternative meanwhile, and the alarm says
why.

## 5. Correctness and edge cases

### 5.1 What the counts can and cannot be made to say

- `accepted` counts only tag-verified, replay-accepted frames. A replayed or
  forged data frame does not move it.
- The reported count is under the response tag, and the response is bound to a
  fresh nonce. An old response replayed fails the nonce check, as today.
- `sent` is local, and the attacker cannot move it except by making this node
  send *more*, which only raises the bar.
- Wrapping `u32` arithmetic stays correct as long as fewer than 2^31 frames go
  out between two proofs.

### 5.2 Restarts and re-keying

- **The responder restarts:** its `accepted` starts again from 0, so `da` wraps
  to a huge value and step 3 re-baselines. The replay re-anchor in #155's path
  is unaffected, since it runs on the counter and not on these counts.
- **The challenger restarts:** its table is empty, so the first proof under
  step 1 judges nothing.
- **Re-cached key** (renewal, eviction): the counts and baseline go with the
  entry, so step 1 applies again. An attacker cannot force re-caching, so it is
  not a way to reset the check.

### 5.3 Detection time

When the wormhole opens, `field` has never proven `hq`, so the first proof
passes under step 1 and the route moves. The refresh one interval later is
judged, and it fails. The proof then lapses `MAX_MISSED_PROOFS` intervals after
the last pass. So the first window is blackholed for about three seed
intervals, and later windows by §4.4. Today the blackhole lasts as long as the
attacker wants.

### 5.4 Tests (red first)

Unit tests in `auth/proof.rs`:

1. A response whose count shows `>= 1/4` of the frames sent since the baseline
   passes and re-baselines.
2. A count below the floor fails, raises `NextHopNotDelivering`, and refuses
   that neighbour until `quarantine_until`.
3. With fewer than `MIN_SAMPLE` sent, the response passes and the baseline is
   kept, and sends accumulate into the next round.
4. A count tampered with on the wire fails the tag.
5. A responder that restarted (count below the baseline) passes and
   re-baselines.
6. The quarantine doubles per strike, stops at the cap, and a passing check
   resets it.
7. A first proof is never judged.

Sim tests:

8. `attack_wormhole_blackhole` flips to `HELD`. The finding must show the
   check as the cause: the route leaves `hq`, and the alarm names `hq`.
   Delivery across the after-window is reported. Once 9-11 are recorded, the
   baseline in `test_red_team.py` and design 09's residual paragraph change in
   the same PR.
9. A new case, `attack_wormhole_greyhole`, carries a fraction `f` of the data
   (0.1 and 0.3). It records the delivery the attacker can hold the route
   with, and that becomes the stated bound.
10. **False positives:** an honest chain with a lossy direct link (loss 0, 30,
    50 and 70%, seeds 0-9), run under main and under the change. It counts the
    next-hop changes and the delivery. The floor stays at 1/4 only if there is
    no extra churn at 50% loss or below. Otherwise the PR lowers the floor to
    the largest value that meets that.
11. `test_wormhole.py`, and the honest wormhole that carries everything, are
    unchanged. A tunnel that carries data is still a working route.

## 6. Observability

- **`AlarmKind::NextHopNotDelivering`**, with `Subject::Node` (the neighbour). It is
  raised on a failed check and cleared on the next one that passes. #160
  covers the dashboards' naming.
- Each failure gets one `debug!` (it is paced by our own challenge cadence and
  cannot be reached by an outsider). It names the neighbour, `ds` and `da`, and
  nothing else.
- Per-neighbour `sent`/`accepted` and the last judged ratio are exposed in the
  security view (`add-metric`), because an app wants to know which neighbour is
  dropping its traffic. That signal is also the per-hop half of roadmap 2.1.

## 7. How this fits with roadmap 2.1 and design 27

- **2.1** (ml lane) is an end-to-end delivery signal. It needs acknowledgements
  from the destination and it catches an insider grey hole. This design is a
  per-hop count authenticated by the pairwise key, and it costs 4 bytes once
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
  per-round count is enough to bound the attacker, at 4 bytes per round.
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
   **Recommendation:** not in the first PR. Keep it all in `auth/`, measure the
   window in test 8, and file the routing half only if 3 intervals proves too
   long.

## 10. Key file map

- `libs/wayfinder/src/auth/mod.rs:546`: `NeighborKeys` gains `sent`,
  `accepted`, `baseline`, `strikes` and `quarantine_until`.
- `libs/wayfinder/src/auth/mod.rs:582`: `OutstandingChallenge` gains
  `sent_at_issue`.
- `libs/wayfinder/src/auth/pairwise.rs:116`: `tag_directed` bumps `sent`.
- `libs/wayfinder/src/auth/pairwise.rs:421`: `accept_recv_counter_windowed`
  bumps `accepted`, but only on `Accepted`.
- `libs/wayfinder/src/auth/proof.rs:132`, `:151` and `:278`:
  `answer_challenge`, `verify_challenge_response` and the frame builder. These
  hold the body layout, the tag over `nonce || count`, and the check.
- `libs/batman/src/wire.rs:850`: the doc comment of
  `BatmanNextHopResponsePacket` (the body layout). It is out of lane and only a
  comment.
- `libs/wayfinder-alarm/src/lib.rs`: `AlarmKind::NextHopNotDelivering`.
- `libs/wayfinder/fuzz/fuzz_targets`: a sibling of `verify_ogm` for the response
  body, a new parser of remote input.
- `sim/scenarios/red_team.py` and `sim/tests/test_red_team.py`: tests 8-10.
- `docs/design/implemented/09-mesh-auth-gaps.md:447`: a note pointing here
  (not a rewrite).
