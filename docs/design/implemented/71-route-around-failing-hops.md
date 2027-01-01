# 71: Route around a next hop that delivery reports say fails

**Status:** Implemented (`wf-mg58`). Merging #621 accepted the recommendations in
§8. Every number up to §10 comes from a throwaway router (§9). §11 has how the
shipped code differs and what was measured on it.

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
- **Goal:** no measurable loss of delivery where nobody is captured.
- **Goal:** no RAM on any node, and no new timer or threshold.
- **Non-goal:** finding out which relay drops the data. The verdict is about the
  route through a next hop.
- **Non-goal:** a relay that drops half or less. It never raises the alarm. That
  is also what lets the attacker of §5 keep a flow it has taken.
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

**The loop rule.** While the hop in use is failing and this node has not yet
re-flooded the originator's newest number (`advertised_tq` is `None`), a path that
does not hold that number ranks below every path that does, and below the hop in
use. Without it, nodes that share a failing relay send their data round in circles
(§5). It matters only in that moment: after the re-flood, the bound of design 47
already asks for the newest number.

**In the engine.** `rank` returns two more fields, after the two that say whether a
path is alive:

```
(keep-alives not missed, not late, allowed by the loop rule, not failing, effective TQ, TTL at TQ 0)
```

- Both go *below* the first two because a silent path is probably dead, and a
  failing one may still carry something.
- They go *above* TQ, so they also work on long paths, where the TQ is 0 and there
  is nothing to scale (design 66).
- The loop rule goes above "not failing", or a path that is not failing would win
  with an old number, which is the move it exists to stop.
- `select_path` is the only caller that passes them. `displace_weakest` passes
  "true" for every path, so slot admission does not change.
- All filters stay in front: age, proof, `not_via`, and the bound of design 47.
  The rule only reorders paths that are allowed today, so it never costs a route.

**With #596.** A refusal there is not a filter. It is a new first field, `tier`, and
a refused neighbour stays usable as a last resort. Whichever of the two merges
second, the key is:

```
(tier, alive, on time, allowed by the loop rule, not failing, effective TQ, TTL)
```

- **`tier` stays first.** A refusal rests on the neighbour's own signed count and
  lasts minutes. The alarm here can be caused by a third party and fades. With "not
  failing" first, a source would go back to a wormhole #596 still refuses as soon as
  the alarm on it fades.
- #596 has a loop rule of its own for a *refused* hop in use: older offers are
  filtered out. Both stay, since each covers its own cause.
- This key is from reading both changes. The two have not run in one build.

**State.** `OriginatorRecord` gains `failing: u8`, one bit for each slot of
`paths`. The record stays at 128 bytes, because the byte falls into padding
(compiled with the field added, for the host and for `thumbv7em-none-eabihf`). The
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
| 1 | nothing | 0.858 | 0.858 | 0.0 [-0.3, +0.4] |
| 1 | drop data | 0.692 | 0.753 | +6.0 [+2.7, +10.3] |
| 1 | drop data and reports | 0.691 | 0.738 | +4.6 [+2.0, +8.1] |
| 1 | drop reports, carry data | 0.862 | 0.858 | -0.4 [-0.8, -0.1] |
| 1 | the waiting dropper (§5) | 0.814 | 0.812 | -0.3 [-0.8, +0.3] |
| 4 | nothing | 0.834 | 0.832 | -0.2 [-0.5, 0.0] |
| 4 | drop data | 0.379 | 0.479 | +10.0 [+5.5, +15.5] |
| 4 | drop data and reports | 0.382 | 0.448 | +6.6 [+3.5, +9.9] |
| 4 | drop reports, carry data | 0.832 | 0.833 | +0.1 [-0.2, +0.4] |
| 4 | the waiting dropper (§5) | 0.699 | 0.699 | 0.0 [-0.6, +0.6] |

From 25 to 89 s the changes are within two points of these. The largest loss there
is the waiting dropper's, with one captured: -1.1 [-1.9, -0.4].

**Nodes that share one relay.** The random fields do not show what happens here, and
it decided the loop rule. Three to six senders hear each other, and relay N is their
only way to D. Each sends 5 packets a second, seeds 0-5, 30 to 425 s. "Reports lost"
means N carries all data and none of D's reports arrive. "Lossy relay" means N loses
60% of the data by chance, with no attacker anywhere.

| senders | case | radio sends per packet, today | with the rule | delivered, today and with the rule |
|---|---|---|---|---|
| 3 | reports lost | 2.0 | 2.1 | 100%, 100% |
| 4 | reports lost | 2.0 | 2.2 | 100%, 100% |
| 5 | reports lost | 2.0 | 2.2 | 100%, 100% |
| 6 | reports lost | 2.0 | 2.3 | 100%, 100% |
| 3 | lossy relay | 1.4 | 1.5 | 40%, 40% |
| 4 | lossy relay | 1.4 | 1.5 | 40%, 40% |
| 5 | lossy relay | 1.4 | 1.6 | 40%, 40% |
| 6 | lossy relay | 1.4 | 1.6 | 40%, 40% |

No packet looped in any of these runs. **The rule still costs 6 to 18% more radio
sends here and gains nothing**, because there is no better way and the senders try
each other before they learn that. Without the loop rule, five senders made 12.4
sends per packet with reports lost (18% looped, 82% delivered) and 14.9 with the
lossy relay (27% looped, 31% delivered). Those four figures are the
security-engineer's, from the same prototype.

**Most of the loss stays.** The source can only pick its own next hop. In the
shadow sweep, the best next hop in the source's record was worth 0.61 with four
captured. Beyond that, relays would have to act as well, and a relay gets no
reports about other nodes' traffic.

**Other fields**, signed and tracked, nobody captured:

| | today | with the rule |
|---|---|---|
| delivered, all radios still (20 fields) | 0.832 | 0.831, change [-0.4, +0.3] points |
| half the radios at 5 m/s | 0.863 | 0.863, change [-0.3, +0.4] |
| half the radios at 20 m/s | 0.861 | 0.862, change [-0.1, +0.5] |
| delivered after a relay dies, adverts only (39 fields) | 0.724 | 0.723 |
| the same, keep-alives every 500 ms | 0.770 | 0.768 |
| median time to recover from it | 2.3 s, 2.7 s | the same |

## 5. The questions `wf-6u6g` lists

**A relay that drops reports and carries data.** This is the case design 46 §3.6
puts first. An honest hop N looks bad because the reports about it do not come back,
so the flow may move to M. Anyone who can stop the reports can cause that. A captured
relay on the way back can. A jammer that picks reports out by their type byte, which
is sent in clear, might, and nobody has simulated that.

- *Winning traffic on the fields.* The dropper in the fourth and ninth rows of §4
  lets a flow's reports through while it carries that flow, so it looks good. *This*
  dropper wins nothing: the share of packets that cross a captured radio is 0.195
  today and 0.197 with the rule for one captured, and 0.567 and 0.554 for four.
- *Taking a chosen flow.* This is new, and it is the price of the rule. It needs a
  layout where all of D's reports cross the attacker. There are two relays, N is the
  better one, and M carries 1 to 2% of the flow today. 730 s, 5 packets a second:

  | what M does | delivered today | with the rule, mean (range) | sent through M |
  |---|---|---|---|
  | drops everything, and all reports (4 seeds) | 98 to 99% | 92% (91 to 93) | 8% |
  | waits, then drops nothing (8 seeds) | 100% | 100% | 84% |
  | waits, then drops 25% by chance | 99.6% | 82% (79 to 88) | 72% |
  | waits, then drops 3 of every 8 by number | 99.6% | 77% (75 to 86) | 60% |
  | waits, then drops 4 of every 8 by number | 99.2% | **75%** (66 to 82) | 51% |

  "Waits" means M passes the flow's reports only once it has carried 40 of its
  frames. By then most of N's frames have timed out as lost, while M's own can still
  be confirmed. The ml-engineer found this one, and the security-engineer the
  versions that drop by number.

  **So the price is up to 25 points on that flow, 34 in the worst run.** M's own alarm
  stays quiet: a window of 4 lost in 8 folds to 127, and the alarm needs 128, so only
  other losses on top can raise it. The operator sees an alarm that names N, the
  honest hop. "Every hop is failing, so today's order returns" does not help, because
  M is not failing.

  What limits it is the layout. On §4's random fields the waiting dropper (16 frames,
  25%) changes delivery by -0.3 and 0.0 points, and by -1.1 at worst.

**Loops.** Nodes that share a failing relay loop their data without the loop rule.
Traced in the five-sender layout:

1. All five mark N at about the same time, because N's losses hit them alike.
2. D's next advert, number 32, reaches all five through N first. That clears the
   bound of design 47 at each of them.
3. Each still holds what the others offered for number 31. Those offers were built on
   N, and are not failing, so each node moves to one. Two that pick each other loop.

In the run traced in full (seed 1), 99 moves left a failing hop in that moment, and
all 99 went to an offer with the older number. The loop rule forbids that move. An
offer of the newest number, taken before this node has re-flooded it, cannot have
been built on this node's own copy.

**The four-slot ledger is not the cause.** It was suspected, because with five next
hops one verdict is always forgotten (§6). With room for eight, five senders loop as
much: 8.3 to 11.4 sends per packet, 11 to 17% looped (4 seeds). The slots do matter
to how long it lasts. When all of a node's hops are marked, today's order returns and
it uses N again. In one run each, that held 69% of the time with four senders, 13%
with five, and 58% with five and eight slots.

**What the loop rule does not cover.** It covers the move away from a failing hop,
whatever the number of nodes or slots. It does not cover two cases design 47 §11
already leaves open:

- A node *keeps* a next hop that is not failing and holds an older number, while a
  failing hop brings the newest. Three or more such nodes could close a circle.
- The hop in use goes silent or late, which drops the bound, as today.

Neither showed in the shared-relay runs. On the fields, 0.02 to 0.10% of packets loop
from 89 to 239 s, with the rule and without, and no row has more than 0.12% earlier.

**Going back to the dropper.** It happens. An unused hop's alarm fades in 45 to
105 s, and the flow tries it again. It can also clear within 1 to 2 s, when a late
report confirms the frames that were still pending. Going back is wanted, since the
loss may have been a fade. A hold that doubles on every relapse, from 60 s to 16 min,
was tried (`hold` in §9). On the fields it is within a point and a half of the rule
without it, either way, and against the waiting dropper it does no better (80%
against 82%). That is not worth the state.

**Every hop reads bad.** Then no hop ranks below another for it, and the order is
today's. That holds only while the ledger remembers all of them at once, which it
cannot for a node with more than four next hops toward D. This also covers a
destination whose 32 receiver rows are full or held by replay (design 46 §4.4), and a
flow too fast for its return path.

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
  (less than a point in every cell, measured without the loop rule).
- **Five hops for one destination.** The ledger has four slots per destination and
  drops the one unused for longest, which is often a failing one. That hop then
  starts clean and has to be caught again. A record holds four paths, but they change,
  so five neighbours that can all reach D are enough. In the traced run it happened
  156 times in 400 s over five senders, and 139 of those forgot a failing hop. The
  cost is more moves, not loops (§5).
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
- **Scale TQ by the ratio, only while failing.** The bean's rule. Four captured, one
  schedule, neither with the loop rule: +9.8 points for dropped data against +9.6 for
  this design, and +4.3 against +6.1 when reports are dropped too. No clear
  difference, and it does nothing at TQ 0, needs a number per path where this
  needs a bit, and it needs its own rule for when every hop fails.
- **A growing hold, or no bound for a failing hop.** Both measured, neither helps on
  the fields (§5, §6).
- **No loop rule.** The first version of this design. The random fields show no
  clear difference, and nodes that share a relay loop (§4, §5).
- **More ledger slots instead of the loop rule.** Does not stop the loops (§5).
- **A new map in the engine**, keyed (destination, neighbour). The ledger already
  is that map.
- **Put the verdict in what a node advertises.** Every node downstream would then
  act on one node's verdict about its own flows, which an insider could cause at
  will.

## 8. Decisions

All four were accepted as recommended when #621 merged.

1. **Rank a failing hop last, using the alarm as it is, with the loop rule.**
   Recommended. It gives back 5 to 10 points where captured relays drop data. Where
   nobody is captured it costs no measurable delivery, and 6 to 18% more radio sends
   for nodes whose only way is a failing relay.
2. **Accept the new attack in §5.** An attacker that all of D's reports cross can take
   a flow it carries 1 to 2% of today, and cost it about 25 points (34 in the worst
   run). Its own alarm stays quiet and the alarm names the honest hop. Today it
   hardly touches that flow. Recommended all the same: it needs that layout, on the random
   fields the same dropper costs about a point at most, and there the rule gives
   back 5 to 10 points against relays that simply drop data. Declining it means not
   building this design, since any rule that acts on missing reports can be fed
   missing reports.
3. **On wherever tracking is on, with no switch of its own.** Recommended. An
   operator already chooses `track_data` per link, and it is off by default. A
   second switch would mean an alarm that says traffic is being lost while the
   router knowingly keeps losing it.
4. **No growing hold now.** Recommended. Add it if a real deployment shows flows
   going back to the same dropper for hours: it costs about five bytes for each of
   the ledger's slots, on hosts only.

## 9. How it was measured

The prototype and the scripts are in comments on this doc's PR. They are not for
merging, and this section is the record. **Every "with the rule" figure in §4 and §5
has the loop rule on** (`latchloop`), and "today" is the same build with the rule off.
Figures from builds without the loop rule say so where they stand; the `hold` ones are
among them.

How the prototype differs from §3:

- It copies the verdicts to the engine before each packet the node sends and on each
  `poll_delivery`, not on an OGM. A packet the node sends sees the same verdict either
  way.
- It keeps a list of up to eight (hop, ratio) pairs on the record, not one bit per
  path slot. The ledger still has four slots, except in the eight-slot runs.

The droppers:

- *Drop reports, carry data* passes a flow's reports for 400 frames after it last
  carried that flow. The 400 counts every frame the relay sends, adverts included.
- *The waiting dropper* on the fields passes them after 16 frames of the flow with no
  gap over 8, for the same 400 frames, and drops 25%. In the two-relay layout it waits
  for 40 frames, and a filter on N stands in for a way back that crosses M.

Not measured: a mesh over real radios; flows much slower or faster than 2 to 5 packets
a second; a jammer that picks out reports by their type byte; a real way back through
the attacker; the rule together with #596; and a shared radio channel where frames
collide, which is where the extra sends of §4 would cost most.

## 10. For the implementer

Failing tests to start from:

1. `libs/batman`: a failing path loses to a usable one with a lower TQ; to one at
   TQ 0 whose TTL shows it is long; but beats a late one and one that missed its
   keep-alives. The long path has to be long: #596 reads TQ 0 after a few hops as a
   last resort and puts it in the lowest tier.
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
10. `libs/batman`, the loop rule: the hop in use is failing and brings the newest
    number, and another path holds the number before it. Selection stays until that
    path brings the newest number too, then moves. With the hop in use not failing,
    the choice is today's.
11. `libs/wayfinder-test`: five senders that hear each other, one relay, and no
    reports arriving. No packet visits a node twice. It must fail without the loop
    rule.
12. `libs/batman`, once #596 is in: N is failing, W is refused and not failing. The
    source stays on N.
13. `libs/batman/src/capacity_tests.rs`: `OriginatorRecord` is no larger than 128
    bytes. The test there allows 160.

| file | change |
|---|---|
| `libs/batman/src/engine.rs` | `rank`, `select_path`, `displace_weakest`, `purge_stale`, the withdrawal's `retain`, new `set_failing` |
| `libs/batman/src/lib.rs` | `OriginatorRecord::failing` and its one path-removal method |
| `libs/batman/src/capacity_tests.rs` | the record's size |
| `libs/wayfinder/src/delivery.rs` | a read of whether (destination, hop) holds the alarm |
| `libs/wayfinder/src/tracked.rs` | the two calls of `set_failing` |
| `libs/wayfinder-py/src/state.rs` | the record's new field in its destructuring (out of lane, does not compile without it) |

Afterwards, run §4 and §5 again on the built router: the fields, the shared relay,
the waiting dropper and the one that drops by number. `delivery_rank_shadow.py` stops
at 90 s and lacks those arms. The ml-engineer adds them in `sim/`.

## 11. As built

What differs from §3 and §10:

- **The engine is told one hop at a time.** `note_failing(now, dest, hop, failing)`
  takes the place of `set_failing` and its closure, because the ledger is borrowed
  while it tells its changes.
- **The ledger tells changes per destination.** It told a recovery only once a hop
  failed for nobody. It now also says when a hop is cleared for one destination,
  or when that verdict is lost to eviction.
- **Four places drop a path, not three.** The fourth is a revoked neighbour.
- **`next_hop_unproven_ok` ranks the same way.** It finds routes for certificates
  and shares the ranking, and a relay that drops data may drop those too.
- **#622 added "no packet came back by it" to the ranking**, above "on time". A
  failing hop still ranks above a path that a packet has come back by.

**The ranking is compiled once now, not twice.** That more than pays for the rule on
the boards, which never use it. RAM and the deepest stack chain do not grow.
It costs a host about 50 ns for each unicast frame it forwards on an open mesh
(`rx/unicast_forward`, 232 to 285 ns). With tags on, or in the whole host cycle, it
does not show (`rx/unicast_forward_authed` -3%, `host/unicast_forward` -0.4 to +4%).

**Delivery on the built router**, against `main` at `8e1fdd17`. The fields of
`delivery_rank_shadow.py`, 25 to 89 s, seeds 0-19 on one OGM schedule, 95% intervals
over seeds:

| captured | what they do | before | with the rule | change, points |
|---|---|---|---|---|
| 1 | nothing | 0.861 | 0.859 | -0.2 [-0.6, +0.2] |
| 1 | drop data | 0.702 | 0.742 | +4.0 [+1.1, +7.1] |
| 1 | drop data and reports | 0.699 | 0.739 | +4.0 [+1.9, +6.3] |
| 1 | the waiting dropper (16 frames, 25%) | 0.818 | 0.815 | -0.4 [-0.9, +0.1] |
| 4 | nothing | 0.836 | 0.836 | +0.1 [-0.4, +0.6] |
| 4 | drop data | 0.360 | 0.434 | +7.4 [+4.2, +11.0] |
| 4 | drop data and reports | 0.360 | 0.424 | +6.5 [+3.3, +10.5] |
| 4 | the waiting dropper (16 frames, 25%) | 0.690 | 0.684 | -0.6 [-1.5, +0.3] |

The rest of §4 and §5 is measured on the built router in `wf-izh1`'s scripts
(`failing_fields.py`, `shared_relay.py`, `chosen_flow.py`). §4's own table, again on
the built router at `10801045`: `failing_fields.run_one`, four captured, seeds 0-19
on one OGM schedule (`--mac-offset 0`), 89 to 239 s, 95% intervals over seeds:

| timing | what they do | before | with the rule | change, points |
|---|---|---|---|---|
| tick | drop data | 0.396 | 0.477 | +8.1 [+4.2, +12.5] |
| tick | drop data and reports | 0.396 | 0.453 | +5.8 [+2.5, +9.1] |
| arrival | drop data | 0.366 | 0.434 | +6.8 [+3.6, +10.8] |
| arrival | drop data and reports | 0.366 | 0.406 | +3.9 [+2.3, +5.6] |

Under §4's tick timing the built router delivers what the prototype did (0.477
against 0.479, 0.453 against 0.448), and the gains' intervals overlap §4's. Under
arrival timing, which the drivers use, it gains 1.3 and 1.9 points less. Loops stay at
0.01% or under.

**When both hops fail, the worst one can win.** §5's "every hop reads bad" returns
the usual order. In one run of `delivery_reports.py` that put a flow back on a relay
that drops everything for 42 s, while the other hop still delivered (`wf-7rb2`).
On that script's grid it is not rare: 5 of 20 runs of the `dropped` arm delivered
under 65% (seeds 0-9, two OGM schedules). All 20 still beat `main`.

**A dropper that never waits holds its route for longer.** §6 says the move can wait
for the next OGM. It can wait for more than one. After the re-flood, the bound of
design 47 keeps the source on the failing hop until another offer is good enough. A
dropper that skips the random wait of design 61 always delivers the advert first. The
security-engineer measured this with the honest relay on a poorer link (two shared
segments, 10 seeds, `timing="arrival"`):

| the dropper | source leaves it after | delivered, 10 to 198 s after the attack |
|---|---|---|
| waits like everyone | 8 to 11 s | 94 to 96% |
| never waits | 8.5 to 22 s | 84 to 96% |

On separate point-to-point links, and with a longer way round, not waiting gained it
nothing. Where the source does not pace its re-floods, the dropper keeps the route: in
a router test the source was still on it after 600 s. The host and embedded drivers
both pace, so that affects only simulator runs with `timing="tick"`.
