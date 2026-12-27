# 71: Route around a next hop that delivery reports say fails

**Status:** Proposed. Merging this accepts the recommendations in §8. Nothing here
is built; every number comes from a throwaway router (§9).

**Scope:** next-hop selection in `libs/batman` (`rank`, `select_path`), and the
verdicts `libs/wayfinder` already keeps (`delivery.rs`, `tracked.rs`). **Not
touched:** the wire format, TQ, what an OGM carries, any timer, Trickle, the
path slots (design 43), the re-flood bound (design 47), and any board, since
boards track no traffic.

This is the proposal design 46 §3.6 asks for. Beans: `wf-an5z` (the bug),
`wf-6u6g` (the questions this must answer).

---

## 1. Motivation

A captured relay can pass on every advert and drop all the data. Its TQ stays
good, so traffic keeps going into it. With the four busiest relays of a random
field captured, 35% of packets arrive. If the same four went silent, the mesh
would route around them and deliver 79% (`compromised_sweep.py`).

The source already knows. Since design 46 it learns from the destination what
share of its data arrived through each next hop, in reports a relay cannot forge.
It raises an alarm, and keeps using the hop.

## 2. Goals and non-goals

- **Goal:** a source moves its traffic off a next hop that its own reports say
  loses most of it.
- **Goal:** no measurable cost where nobody is captured.
- **Goal:** no RAM on any node, and no new timer or threshold.
- **Non-goal:** finding out which relay drops the data. The verdict is about the
  route through a next hop.
- **Non-goal:** a relay that drops less than half. It never raises the alarm.
- **Non-goal:** choosing by how much a hop delivers. §7 has why.

## 3. Design

**The rule.** A next hop toward D is *failing* while the source's delivery ledger
holds the alarm for (D, hop). A failing hop ranks below every usable hop that is
not failing. Between two failing hops, or two that are not, the ranking is
today's.

The alarm is the one that exists (design 46 §5). It is raised when under half of
the recent frames arrived, over at least 16 judged. It is cleared once the share
lost is back under 0.3, by new verdicts or by the 60 s half-life while the hop is
unused.

**In the engine.** `rank` returns one more field, after the two that say whether a
path is alive:

```
(keep-alives not missed, not late, not failing, effective TQ, TTL at TQ 0)
```

- Failing goes *below* those two because a silent path is probably dead, and a
  failing one may still carry something.
- It goes *above* TQ, so it also works on long paths, where the TQ is 0 and there
  is nothing to scale (design 66).
- `select_path` is the only caller that passes it. `displace_weakest` passes
  "not failing" for every path, so slot admission does not change.
- All filters stay in front of it: age, proof, `not_via`, and the bound of design
  47. The rule only reorders paths that are allowed today.
- If #596 has merged, its refusal of a next hop is one more filter, ahead of this.

**State.** `OriginatorRecord` gains `failing: u8`, one bit for each slot of
`paths`. The record stays at 128 bytes, because the byte falls into padding. The
three places that drop or replace a path (`purge_stale`, the withdrawal of an
echoed path, `displace_weakest`) go through one method that keeps the bits in step.

**Who sets it.** The ledger is the truth and the bits are a copy.
`BatmanEngine::set_failing(now, dest, is_failing)` rewrites the bits of one record
from a closure, and calls `refresh_selection` if they changed. The router calls it:

1. for every destination whose alarm state changed, at the end of
   `tell_delivery_alarms`, and
2. after the engine has handled an OGM from an originator the ledger has a row
   for, because that OGM may have added a path.

The second is what stops a relay from clearing its record by staying silent until
its path ages out, the case §3.6 of design 46 warns about. The ledger's slot
outlives the path. The map keyed (destination, neighbour) that §3.6 sketched, and
the fifth const generic it needs, are not needed.

**When it applies.** Only on an authenticated mesh. On an open one anybody can
forge a report. `CentralRouter` checks this before it calls `set_failing`.

**What others see.** The verdict is never sent. After a move, the node advertises
the TQ of the path it now uses, as after any other change of route. Traffic that
the node relays to the same destination moves too, because there is one selection
(#117). A changed bit does not reset Trickle.

## 4. What it does

`sim/scenarios/delivery_rank_shadow.py`'s fields: 6 to 24 radios, up to half of
them moving, eight flows at 2 packets a second. The captured radios are the
busiest relays and turn at 20 s. Each run lasts 240 s; the figures are for 89 to
239 s, so they include every return to a dropper. Seeds 0-19, one OGM schedule
for one captured radio and two for four. 95% intervals over seeds.

| captured | what they do | delivered today | with the rule | change, points |
|---|---|---|---|---|
| 1 | nothing | 0.858 | 0.858 | 0.0 [-0.3, +0.3] |
| 1 | drop data | 0.692 | 0.751 | +5.9 [+2.6, +10.2] |
| 1 | drop data and reports | 0.691 | 0.735 | +4.4 [+1.8, +7.8] |
| 1 | drop reports, carry data | 0.862 | 0.858 | -0.4 [-0.7, -0.1] |
| 4 | nothing | 0.834 | 0.832 | -0.2 [-0.5, 0.0] |
| 4 | drop data | 0.379 | 0.471 | +9.2 [+5.0, +14.2] |
| 4 | drop data and reports | 0.382 | 0.445 | +6.4 [+3.4, +9.6] |
| 4 | drop reports, carry data | 0.832 | 0.833 | +0.1 [-0.4, +0.4] |

In the first 64 s after the measurement starts the changes are the same within a
point and a half.

**Most of the loss stays.** The source can only pick its own next hop. In the
shadow sweep, the best next hop in the source's record was worth 0.61 with four
captured. Beyond that, relays would have to act as well, and a relay gets no
reports about other nodes' traffic.

**Other fields**, signed and tracked, nobody captured:

| | today | with the rule |
|---|---|---|
| delivered, all radios still (20 fields) | 0.832 | 0.830, change [-0.5, +0.2] points |
| half the radios at 5 m/s | 0.863 | 0.864, change [-0.2, +0.4] |
| half the radios at 20 m/s | 0.861 | 0.860, change [-0.6, +0.5] |
| delivered after a relay dies, adverts only (39 fields) | 0.724 | 0.723 |
| the same, keep-alives every 500 ms | 0.770 | 0.768 |
| median time to recover from it | 2.3 s, 2.7 s | the same |

## 5. The questions `wf-6u6g` lists

**A relay that drops reports and carries data.** This is the case design 46 §3.6
puts first. An honest hop N looks bad because the reports about it come back
through a captured M, so the flow may move to M.

- *Winning traffic.* The dropper in the table is the smart one: it lets a flow's
  reports through once it carries that flow, so it looks good. It gains nothing
  overall. The share of packets that cross a captured radio is 0.195 today and
  0.190 with the rule for one captured, and 0.567 and 0.553 for four. A captured
  relay also has a simpler way to win traffic today: advertise a better TQ.
- *Destroying traffic that never crossed it.* This is new, and it is the price of
  the rule. The worst case I could build has two relays, no report ever coming
  back, and M dropping every packet it is given:

  | 730 s, 5 packets a second, 4 seeds | delivered | sent through M |
  |---|---|---|
  | today | 98 to 99% | 1 to 2% |
  | with the rule | 89 to 91% | 9 to 11% |

  It is bounded because of what happens when every hop is failing: the order is
  then today's, by TQ, and the flow is back on N. M is tried again only when its
  alarm has faded, and loses the flow again after one window of 8 frames plus the
  report timeout. Against that stand the 4 to 9 points gained where the droppers
  are on the path.

**Loops.** The worry was that a node leaves a failing hop, in the moment after a
new sequence number clears the bound of design 47, for a neighbour whose older
offer was built on its own. A rule that forbids that move was tried: it changes
delivery by less than a point in every cell. Without it, 0.02 to 0.10% of
packets loop, against 0.02 to 0.10% today, and no arm has more than 0.12% in
either window. The rule is left out.

**Going back to the dropper.** It happens. An unused hop's alarm clears after 45
to 105 s, and the flow tries it again. That is wanted, since the loss may have been
a fade. A hold that doubles on every relapse, from 60 s to 16 min, was tried
(`hold` in §9). On the fields it is within a point and a half of the plain rule
either way. In the two-relay case above it delivers 92 to 94% instead of 89 to
91%. That is not worth the state now; §8 says when it would be.

**Every hop reads bad.** Then no hop ranks below another for it, and the order is
today's. This also covers a destination whose 32 receiver rows are full or held by
replay (design 46 §4.4), and a flow too fast for its return path.

**A verdict that never expires.** It cannot. The bits are rewritten from the
ledger, and an evicted or cleared row counts as no alarm.

**Long paths.** Covered by ranking above TQ instead of scaling it.

**Which TQ a management read shows.** The one it shows today. No TQ is changed.

## 6. Edge cases

- **One usable path.** It stays in use, failing or not. The rule never costs a
  route.
- **The move can wait for the next OGM.** Once this node has re-flooded the
  newest number, design 47 allows only paths that offered more than it
  advertised. Dropping that bound for a failing hop was tried and gains nothing
  (less than a point in every cell).
- **Five hops for one destination.** The ledger has four slots per destination and
  drops the one unused for longest, which may be the failing one. That hop then
  starts clean and has to be caught again. A record holds four paths, so this
  needs one of them to be replaced.
- **Links that do not track.** Traffic sent on them gets no verdict, so their hops
  never fail. An operator who tracks only some links has the gap design 46 §4.2
  describes, and this rule gives an insider no new way to use it.
- **Boards.** `TRACKED_DESTS` is 0, so `set_failing` is never called and the
  compiler drops the call. A board's own `rank` compares one more constant field.
- **Mixed versions.** Nothing changes on the wire. An old node ranks as today.

**Observability.** Nothing new is needed for a first version. The alarm
`DataNotDelivered` names the hop for as long as it is ranked down, because it is
the same state; `GetDeliveryStatus` gives its ratio; and the routing view shows
the hop now used. `debug!` on a changed bit, with the destination and the hop.

## 7. Alternatives considered

- **Scale TQ by the ratio, always.** Costs fields with nobody captured 1.6 points
  (`wf-6u6g`), because it moves routes over ordinary loss.
- **Scale TQ by the ratio, only while failing.** The bean's rule. In the same
  runs, four captured, one schedule: +9.8 points for dropped data against +9.6 for
  this design, and +4.3 against +6.1 when reports are dropped too. No clear
  difference, and it does nothing at TQ 0, needs a number per path where this
  needs a bit, and it needs its own rule for when every hop fails.
- **A growing hold, a loop rule, no bound for a failing hop.** All measured, none
  helps on the fields (§5, §6).
- **A new map in the engine**, keyed (destination, neighbour). The ledger already
  is that map.
- **Put the verdict in what a node advertises.** Every node downstream would then
  act on one node's verdict about its own flows, which an insider could cause at
  will.

## 8. Decisions

1. **Rank a failing hop last, using the alarm as it is.** Recommended. It gives
   back 4 to 9 points under attack and costs nothing measurable otherwise.
2. **Accept the new attack in §5** (8 points on a flow the attacker never carried,
   in the worst case built). Recommended, because the same attacker does far more
   harm today by dropping what it carries.
3. **On wherever tracking is on, with no switch of its own.** Recommended. An
   operator already chooses `track_data` per link, and it is off by default. A
   second switch would mean an alarm that says traffic is being lost while the
   router knowingly keeps losing it.
4. **No growing hold now.** Recommended. Add it if a real deployment shows flows
   going back to the same dropper for hours: it costs about five bytes for each of
   the ledger's slots, on hosts only.

## 9. How it was measured

The prototype and the two scripts are in a comment on this doc's PR. They are not
for merging. It differs from §3 in one way: it copies the verdicts to the engine
before each packet the node sends and on each `poll_delivery`, not on an OGM. A
packet the node sends sees the same verdict either way.

Not measured: a mesh over real radios, flows much slower or faster than 2 to 5
packets a second, relays that drop under half, a dropper that alternates between
good and bad, and a shared radio channel where frames collide.

## 10. For the implementer

Failing tests to start from:

1. `libs/batman`: a failing path loses to a usable one with a lower TQ; to one at
   TQ 0; but beats a late one and one that missed its keep-alives.
2. `libs/batman`: with both paths failing, the choice is the one made with
   neither failing.
3. `libs/batman`: a failing path alone is still the next hop.
4. `libs/batman`: `next_hop` and the cached `best_next_hop` agree after
   `set_failing`, and it does not reset Trickle.
5. `libs/batman`: the bits follow their paths when an earlier slot is purged,
   withdrawn or displaced.
6. `libs/batman`: with a bit set, the design 47 bound still holds.
7. `libs/wayfinder`: a path that ages out and is learned again is still failing
   while the ledger says so, and is not once the alarm has cleared.
8. `libs/wayfinder`: an open mesh never sets a bit.
9. `libs/wayfinder-test`: S has relays N and M toward D, N preferred, and N drops
   data. S moves to M within two windows, and D receives again. The same with M
   dropping too: S ends on N.

| file | change |
|---|---|
| `libs/batman/src/engine.rs` | `rank`, `select_path`, `displace_weakest`, `purge_stale`, the withdrawal's `retain`, new `set_failing` |
| `libs/batman/src/lib.rs` | `OriginatorRecord::failing` and its one path-removal method |
| `libs/wayfinder/src/delivery.rs` | a read of whether (destination, hop) holds the alarm |
| `libs/wayfinder/src/tracked.rs` | the two calls of `set_failing` |
| `libs/wayfinder-py/src/state.rs` | the record's new field in its destructuring (out of lane, does not compile without it) |

Afterwards, run `delivery_rank_shadow.py`'s fields again on the built router. The
sweeps are the ml-engineer's.
