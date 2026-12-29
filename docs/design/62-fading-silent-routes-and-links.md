# 62 — Sink a silent route first, drop it later, and let a link's keep-alives move its traffic

**Status:** Accepted (merged in PR #519). Part A is implemented (`wf-q7ne`).
So is Part C (`wf-d2rx`). Replaces designs 54 (PR #484) and 58 (PR #488), which
were closed unmerged.

**Scope:** when silence lowers a route's rank, drops it, or moves traffic off a
link. `libs/batman` (path ageing and ranking, and one rule for relays, Part A) and
`libs/wayfinder` (`link_quality.rs`, Part C). Part B, letting a heard
keep-alive hold a direct route, failed the test decision 3 set for it and is
not built (§6.4). **Not touched:** the wire, the
Trickle and keep-alive timers, the learned-interval estimate, the next-hop
proof schedule, and every driver.

---

## 1. Motivation

A router hears two clocks from a neighbour: OGMs, on a Trickle schedule, and
optional keep-alives, where an operator turns them on. Both rates are the
*neighbour's* configuration, which this node is never told: it learns them from
the gaps it hears. The figures below use the defaults, a 1 s to 32 s schedule
and 5 s keep-alives, on every node; §7 covers a neighbour set differently. Designs 54 and 58 each fixed one place where silence on one of them is
misread. They are one question: **what should silence do to a route?**

Ben's answer (2026-12-23) sets the direction. How a route comes back matters
more than how promptly it is dropped, and a route about to be dropped should
already be at the bottom of the list.

What `main` does (`166b7d30`):

| signal | effect today |
|---|---|
| OGMs late by 1.5 learned intervals, and another path is two numbers ahead | the path ranks below the others (design 34) |
| OGMs late, no path two ahead | nothing: the path keeps its full rank until it is dropped |
| OGMs late by 6 learned intervals | the path is dropped |
| three keep-alives missed | the neighbour's paths rank last |
| keep-alives arriving | nothing: a direct route is still dropped when its OGMs are lost |
| one link of two goes silent | nothing for `3 × i_max` (96 s), keep-alives or not |

Three faults follow:

1. **Young routes are dropped while they work** (`wf-q7ne`). While a sender
   backs off, its gaps run 1, 2, 4, 8 … s, but the receiver has learned only
   the short ones. Averaged over 3 to 6 OGMs heard, 39% of routes expire after
   one lost OGM and 87% after two.
2. **Coming back is slow.** A dropped route returns only with the
   destination's next OGM on that path. The node that lost it resets its own
   Trickle timer. The sender has seen no change and stays backed off, so the
   wait can reach `i_max`.
3. **A dead radio keeps its traffic** (`wf-d2rx`). With two radios to one
   neighbour and one silent, traffic stays on it for 92 to 96 s even with 5 s
   keep-alives, because keep-alives are tracked per neighbour.

Giving routes longer (design 54) fixes the first two, but on its own it costs
delivery when a relay really dies, because the dead path keeps its rank for
longer (§6.2). Sinking it first takes all of that back.

## 2. Goals and non-goals

- A route survives two OGMs lost in a row at any point of the sender's
  backoff, as long as the sender's `i_max` is no longer than ours (§3.1, §7).
- A silent route is used only while no path with newer news exists.
- Nothing is dropped sooner than today.
- After a relay dies, traffic recovers at least as well as today.
- Where keep-alives run, missing them on one link moves traffic off that
  link.
- **Not here:** making a sender repeat its OGM when a route is lost (§9), the
  authenticated mesh's proof-driven egress (wf-9o5t), and turning keep-alives
  on by default.

## 3. Part A: sink, then drop

`est` is a path's learned interval (`interval_estimate_ms`, or the seed while
it is zero), `i_max` is `seed_interval_ms()`, and `silent` is the time since
the path was last heard. A path ranks normally until one of these applies:

| `silent` | condition on another eligible path | effect |
|---|---|---|
| over `1.5 × est` | two or more numbers ahead, heard more than `1.5 × est` later | sinks (design 34, unchanged) |
| over `3 × est` | **one** or more numbers ahead | sinks (**new**) |
| over `drop` | none needed | dropped |

```text
drop = max(6 × est, ramp(est))
ramp(est) = min(4·est, i_max) + min(8·est, i_max) + min(16·est, i_max)
```

So a silent path yields to any newer news at half the time `main` takes to drop
it, and the drop itself comes later. §6.5 is why the numbers are 3 and 6.
"Sinks" means the existing
`path_late` verdict: the path ranks below every path that is not late, and is
still used if it is all there is.

**A relay never hands a packet back to the neighbour it came from.** If its best
path for the destination runs through that neighbour, it uses the best of its
other usable paths, sunk ones included, and drops the packet if it has none.
Sending it back can only start a loop: the neighbour chose this node to get it
closer. That holds whatever the packet carries, so all four of the engine's
relays follow the rule:

| relay | when its only path is back |
|---|---|
| `handle_unicast` (data and delivery reports) | the packet is dropped |
| `handle_echo` (reachability probes) | dropped, with today's trace line |
| `handle_credential_control` (certificates and renewals) | dropped |
| multicast, for each remaining destination | that destination leaves the list and counts in `mcast_unroutable_dests`; the others are still sent |

Each is what that relay does today when it has no route. §6 measured
`handle_unicast` only; the other three rest on the argument above. The rule is
about one *neighbour*, for relayed packets: a packet this node originates is not
affected, and a flood still goes out of every interface, including the one it
arrived on. §6.3 is why it is here.

**In the code.** `path_late` gains the second row. `path_stale` computes
`drop`. `select_path`, `next_hop_unproven_ok` and `purge_stale` keep sharing
these two functions, so what is forwarded, reported and purged cannot disagree.
Both are static integer functions on state already held; nothing is added to a
record. The four relays ask for the next hop through one helper that takes
`frame.src`. Its fallback skips design 47's bound on paths that
might run back through this node, as `select_path` does when its next hop is
unusable.

### 3.1 Why `ramp` is the right wait

This is design 54's derivation. `TrickleTimer::on_emit` draws each gap
uniformly from `[I/2, I)` and then doubles `I` up to `i_max`. The last gap a
receiver measured came from some `[J/2, J)`, and `est` is at least that gap, so
`J ≤ 2·est`. The next three gaps are below `2J`, `4J` and `8J`, each capped at
`i_max`. With two OGMs lost, the wanted one arrives within their sum, which is
at most `ramp(est)`.

A path whose sender has reached `i_max` has `est ≥ i_max/2`, so
`6·est ≥ 3·i_max ≥ ramp`: mature paths are dropped exactly when they are
today.

**Checked on a backoff of 1, 2, 4, … 128 s**, 20,000 random schedules for each
point, with the losses starting after 2 to 12 OGMs heard. Our own `i_max` is
128 s too:

| OGMs lost in a row | route dropped today | with this design |
|---|---|---|
| 0 | never | never |
| 1 | about 50% while the sender backs off | never |
| 2 | about 100% while the sender backs off | never |
| 3 | about 100% while the sender backs off | 35% to 60% early in the backoff |

If only the *sender* goes to 128 s and ours stays at 32 s, the cap is too low for
it: no route is dropped with nothing lost, but one lost OGM drops up to 50% of
them, and two up to all, at the worst step. §7 has what that means for new links.

### 3.2 Why it must yield only to newer news

The first prototype sank every path silent for `6 × est`, whatever the others
held. It made loops. With `d` the destination and `b` a relay that has just
died, `a` moved from `b` to `c`, while `c`, which had lost a few of `d`'s OGMs,
moved from `d` to `a`. Each held the other's old route. Requiring a newer
number removed every such loop in §6.2's runs. It is the ordering
destination-sequenced protocols rely on: between paths of different ages, the
newer number wins, and an old number is never a reason to move.

It also keeps the rule honest. If nobody has heard anything newer, the
destination is silent for everyone and moving gains nothing.

### 3.3 A relay that meets its own packet again

Added later (`wf-laeb`, `wf-f4yk`). §3.2 stops most loops but not those between
offers that are all young enough. A loop of three or more nodes then lasts until
the destination's next OGM, and it can hold that OGM off: every packet goes round
until its TTL of 50 is used up, and on a shared channel those frames collide with
the OGMs. In the worst run found, six OGMs in a row were lost and a call was
silent for 42.5 s.

So a node remembers the last eight unicasts it relayed: a 32-bit hash of the
length and the first 96 bytes after the TTL, the TTL, the neighbour the packet
went to, and when. A packet that arrives again with a TTL at least three lower went round a
loop, since a relay never hands one back and so no loop has two nodes. Then:

1. The path it was sent along ranks below every other live path to that destination,
   until the next OGM on it. The exception is where one of them is through a
   neighbour refused for swallowing data (design 36): then this path ranks as if
   nothing had come back, or such a neighbour could win the route back by faking a
   loop. Its last offer has been shown to be wrong. If an OGM
   has come on it since the packet left, the packet says nothing about that offer:
   the path is left alone and the packet goes on as if it were new.
2. The packet goes out by the best other path, once. If it comes back a second
   time, or there is no other path, it is dropped.

Nothing goes on the air for this and nothing is added to a frame. It costs 136 B of
RAM. A path ranked down this way is still used when it is the only one.

**Measured** on the runs that loop without it, 69 of 542: 30 radios that all send to
one (`wf-22cc/` on `claude/project-thread-2ax8ea`), and `valley_rescue.py`, 80
runs of each layout.

| | before | with this |
|---|---|---|
| crowded mesh, to the common radio, 32 runs, mean / worst | 99.3% / 89.1% | 99.9% / 99.4% |
| rescue call while the box is down, 36 runs, mean | 75.3% | 77.8% |
| rescue call after it is back, mean | 90.4% | 95.1% |
| rescue call, seed 27, longest silence | 42.5 s | 3.7 s |

Bytes sent fall by about 1% in the crowded runs. One of the 36 rescue runs got
worse by more than 0.3 s (3.6 to 5.8 s of silence), and one delivers less once the
box is back (100% to 96.5%). At four and five times the load, 50 runs are
the same or better: two crowded ones still looped, and both improve.

Only dropping the packet was tried too. It frees the channel, but the
nodes keep pointing at each other: seed 27 is still silent for 18.4 s, and one
crowded run fell from 99.7% to 84.4%.

**What it does not do.** Multicast lists, echoes and certificate requests are not
remembered. A node that relays more than eight other packets before the first
comes back does not notice the loop. An application that sends the same bytes
over and over, on a route that has just grown by three hops, looks like a loop
once: each relay behind the new hops takes its second-best path until the next OGM,
or drops that one packet if it has no other. The new TTL is remembered, so the
next copy is an ordinary packet again.

**What a false return can do.** Payloads are not encrypted, so any node in range can
record a unicast and send it to the relay again with a TTL three lower. If the
relay believes it, its best path to that destination ranks last until the next OGM, unless a neighbour
refused under design 36 offers one too,
and a re-flood it is still holding for that path is not sent. Two frames per OGM
interval hold the path down. The sender needs no traffic to that destination
itself, and what it does applies to everyone's packets through that relay and to
the relay's own. The path taken instead may run through the sender, which can then
drop the data. That is a way around the TQ clamp in `handle_ogm`, which is there to
blunt such attraction.

- **A direct link is safe.** A packet handed to its own destination stops there and
  is not remembered, so only paths of two or more hops can be marked.
- **On an authenticated mesh an outsider cannot do it.** `required_proof`
  (`wayfinder-driver-core`) asks for a pairwise tag on every type that is relayed
  here, and `strip_directed` checks it before the engine sees the packet. The tag
  covers the TTL, and `verify_directed` accepts each counter once.
  `a_recorded_unicast_sent_again_does_not_look_like_a_loop` pins it.
- **A member can**, at any relay that is its neighbour, for any destination more than
  one hop from that relay to which it has another path. Accepted: the other paths are
  still ranked by TQ, and the marked one is back with its next OGM.
- **On an open mesh anyone in range can**, as they can forge an OGM there.

**Someone else's packet can be dropped.** A neighbour that hears a packet before the
relay does can send the relay a copy with a high TTL and one byte changed after the
96th. The real packet then looks like a return: with one path it is dropped, with two
it takes two copies. Each packet lost costs the sender a copy. Hashing all of it
would not help, because collisions of FNV-1a are easy to make. A node that close can
also jam, so this is accepted.

## 4. Part B, not built: a heard keep-alive keeps a direct route

Recorded so that it is not proposed again without an answer to §6.4's cost:
with relearning it still costs working routes on fresh still deep fields, so
by decision 3's own condition it is not built, and wf-kah1 goes back to
`draft` with the numbers.


A path whose neighbour **is** the destination is not dropped while that
neighbour's keep-alives are arriving, meaning a keep-alive record exists and
`keepalive_missed` is false. The exemption applies in `select_path` and
`purge_stale` alike.

- **Only the direct path.** A keep-alive proves the neighbour is alive, not
  that its route onward still works, so paths *through* it age as in Part A.
- **It can still sink.** Part A's ranking applies, so a neighbour whose OGMs
  no longer arrive directly gives way to a relay with newer news.
- **It relearns its interval.** When an OGM arrives on a path already past
  `drop`, `est` goes back to zero, as it would on a path that had been dropped
  and learned again. Otherwise the long gap becomes the path's interval, and a
  weak direct link that is heard now and then is never late again (§6.4).
- **The other filters still apply.** On an open mesh the neighbour must have
  echoed one of our last 16 emissions; on an authenticated one it must hold a
  current proof. A link that has become one-way is not held up by this: on an
  open mesh the hold lapses once the neighbour's last echo leaves that window,
  because echoes ride the OGMs that are not arriving.
- **Bounded.** In any case the exemption ends at `STAMP_AGE_CEILING_MS` (a day), so
  `last_heard` never nears `Millis`'s half-range.

Missed keep-alives keep today's meaning in the engine: after
`3 × peak gap`, every path through that neighbour ranks last.

**The engine's budget stays at `3 × peak`.** wf-djrh notes that jitter can trip
it after one lost keep-alive, and asks whether to double it to match Part C.
Measured, doubling costs more than it saves: with a mature relay dying on clean
links and 5 s keep-alives, the median time to restore delivery goes from 10.6 s
to 21.8 s and delivery over the next two minutes falls by 6.8 points (±0.6,
200 runs). A false alarm here only reorders paths and heals at the next
keep-alive.

## 5. Part C: a silent link gives way

This is design 58's rule, unchanged. It answers a different question, *which of
two radios* to use for a neighbour that is alive, so it lives in the
link-quality table and does not meet Parts A and B.

Each `LinkQualityRecord` gains two `u32`-sized fields: `last_keepalive`, and
`keepalive_gap_ms`, a peak hold of the gaps between this neighbour's
keep-alives on this interface (`max(gap, old × 7/8)`). `0` means none heard,
`u32::MAX` one heard and no gap yet. `best_interface_among` calls a link quiet
once nothing at all has arrived on it for:

```text
3 × i_max                                     no gap learned (today's rule)
min(3 × i_max, 2 × 3 × keepalive_gap_ms)      otherwise
```

- **Why `2 ×`.** A gap is drawn from `[I/2, I)`, so twice the peak bounds the
  sender's interval and two lost keep-alives in a row never trip it. Here a
  false alarm moves traffic to the slow radio, and the wait it is compared
  with is 96 s, so the longer budget is worth it where it is not in the engine (§4).
- **When keep-alives stop but the link works.** Any frame arriving more than
  the keep-alive budget after the last keep-alive resets `keepalive_gap_ms` to
  `0` before it is counted (and then counts as the first one, if it is a
  keep-alive). The link is ranked quiet once, until its next OGM, and never
  flaps.
- **First gap of 0 ms** leaves the row as if none were heard.
- **Clearing.** `expire_silent` also resets a cadence whose `last_keepalive`
  is a day old.
- **Feeding.** `handle_rx` already decodes the packet type before it updates
  the table, and passes whether the frame is a keep-alive.
- **Authenticated mesh.** Egress comes from the proof (design 52 §4). This
  rule reaches it only on `interface_to_neighbor`'s fallback, for a neighbour
  with no proof yet.

Expected on wf-d2rx's case: under 30 s with 5 s keep-alives, against 92 to
96 s. In the implementing PR's integration test it is 25 s, against 94 s, and
the test pins it at 31 s. Cost: 8 bytes a row, so 128 bytes on the 16-row boards.

## 6. Measurements

A prototype of Parts A and B, run in the Python simulator with arrival timing
and the default 1 s to 32 s schedule except where stated. The patches and the
harness are in commit `0273d3f2` of PR #519, under
`docs/design/62-prototype/`, the second version of Part B in `e524075b`, and
Part A as recommended here, with its scripts, in `2aac915d`. Part C is not
prototyped.

*54 alone* is `drop` without the new sinking row. *A* is Part A as §3 has it.
*A₆* is its first version, which sank at `6 × est` and let relays send packets
back. *A₆ + B* adds Part B, which was only measured on that version.

### 6.1 Routes that work are kept

Two nodes start together on a link with random loss, one streaming 5 packets/s
to the other for 240 s, 400 seeds. A run counts if, after its first packet, the
sender had no route for more than one packet in a row.

| loss | keep-alives | today | 54 alone | A | A₆ + B |
|---|---|---|---|---|---|
| 10% | off | 13.8% | 0 | – | – |
| 20% | off | 23.2% | 1.5% | 1.5% | – |
| 35% | off | 34.2% | 4.0% | 4.0% | – |
| 35% | 5 s | 38.2% | 5.8% | 5.8% | **0.8%** |
| 50% | 5 s | 44.0% | 15.8% | 15.8% | **5.5%** |

Today the median outage is 2.6 to 5.8 s and the longest without keep-alives is
25.8 s. With two nodes there is no other path to sink below, so *A* and *A₆* are
the same here. The keep-alive rows show the third fault of §1's table: today
keep-alives do nothing for a route.

### 6.2 Dead relays are left

Four nodes: `a` streams to `d` through `b` or `c`, and the relay in use is
killed, either while its paths are young (12 or 25 s in) or mature (400 s).
Change in the share of packets delivered over the next 120 s, in points
against today, paired by seed, with 95% intervals; about 600 seeds per row (300
for the last). "Looped" counts packets that visited a node twice.

| killed at, loss | today | 54 alone | A₆ | A | A against 54 alone | looped: today / A |
|---|---|---|---|---|---|---|
| 12 s, 10% | 70.9% | −2.3 ±0.7 | −0.9 ±0.6 | **+0.6 ±0.7** | +2.9 ±0.6 | 35 / 0 |
| 25 s, 10% | 64.4% | −2.0 ±0.8 | −1.0 ±0.7 | **+1.8 ±0.9** | +3.8 ±0.8 | 0 / 0 |
| 12 s, 20% | 52.9% | −1.2 ±0.9 | 0.0 ±0.9 | **+0.9 ±0.9** | +2.0 ±0.5 | 27 / 0 |
| 25 s, 20% | 50.4% | −3.3 ±1.0 | −1.9 ±0.9 | **−0.1 ±1.0** | +3.2 ±0.7 | 10 / 0 |
| 400 s, 10% | 45.6% | – | +0.2 ±1.5 | **+0.4 ±1.6** | – | 0 / 0 |
| 400 s, none | 63.4% | 0 | – | – | – | 0 / – |

Part A wins back everything the longer wait costs: no row is measurably below
today, and one is above it.

With 5 s keep-alives:

| killed at, loss | today | A₆ | A | looped packets (runs): today / A₆ / A |
|---|---|---|---|---|
| 12 s, 10% | 71.9% | 0.0 ±0.6 | **+1.3 ±0.7** | 35 (6) / 250 (10) / **0** |
| 12 s, 20% | 54.9% | +0.5 ±0.8 | **+1.4 ±0.8** | 217 (22) / 987 (46) / **0** |

### 6.3 The loops with keep-alives on, and what removes them

The first version made these loops four to seven times as common. In the longest
one, one relay dies and the other loses three of the *destination's* keep-alives
in a row. Both survivors then distrust a next hop, hold copies of the same OGM,
and pick each other until the next OGM. `main` does this too; longer-lived paths
give it more to pick from, and sinking at 3 instead of 6 makes slightly more
(311 and 1,276 packets).

§3's rule that a relay never sends a packet back removes all of them, today's
included, and delivery rises slightly rather than falling. On its own, added to
*A₆*, it gives 0 loops and +0.1 ±0.6 and +0.8 ±0.8 points against today.

**What it does not do.** It stops two nodes bouncing a packet. A loop through
three or more nodes is untouched, and this mesh of four is too small to form
one. On the larger fields of §6.4 nearly all loops are of that kind: the rule
changes the looped share there by under 0.01 points. They are no more common
than today, within the interval.

Two remedies were tried first and rejected:

- **Doubling the engine's keep-alive budget** halves them and costs §4's 6.8
  points.
- **Letting a missed keep-alive sink a path only below one at least as new**
  leaves them unchanged (1,020 against 987), because the copies are equally
  new. Requiring strictly newer would also stop the switch away from a dead
  relay until the next OGM, which is what keep-alives are for.

### 6.4 Larger and moving fields

`mobility_sweep.run_field`, seeds 0–39, Trickle at 200 ms to 2 s, no traffic.
*Working* is the share of reachable pairs whose route holds end to end, as the
mean change per field against today with a 95% interval. *Loop* is the share of
reachable pairs in a loop, pooled. This table is *A₆*; the recommended version
follows it.

| field | keep-alives | working today | A₆ | A₆ + B | loop: today / A₆ / A₆ + B |
|---|---|---|---|---|---|
| default, still | off | 95.6% | +0.3 ±0.6 | – | 0.020% / 0.020% / – |
| default, 20 m/s | off | 94.4% | −0.1 ±0.2 | – | 0.027% / 0.022% / – |
| deep, still | off | 72.2% | +0.1 ±0.9 | – | 0.218% / 0.184% / – |
| deep, 20 m/s | off | 56.5% | 0.0 ±0.9 | – | 0.229% / 0.234% / – |
| default, still | 0.5 s | 95.5% | +0.1 ±0.3 | 0.0 ±0.3 | 0.027% / 0.021% / 0.017% |
| default, 20 m/s | 0.5 s | 94.3% | 0.0 ±0.2 | 0.0 ±0.2 | 0.027% / 0.017% / 0.017% |
| deep, still | 0.5 s | 72.0% | +0.1 ±1.0 | −0.7 ±1.0 | 0.196% / 0.231% / 0.222% |
| deep, 20 m/s | 0.5 s | 55.9% | +0.5 ±0.7 | +0.5 ±0.7 | 0.310% / 0.330% / 0.282% |

Nothing moves outside its interval against today, and the loops of the first
prototype do not appear at scale. Sinking at 3 instead gives +0.4 ±0.9 (still) and
0.0 ±0.8 (20 m/s) on the deep fields without keep-alives.

**Real packets, with the recommended version.** Deep fields 40–79, eight streams
of 2 packets/s each, change against today in points:

| field | Trickle | keep-alives | delivered today | A | looped today | A |
|---|---|---|---|---|---|---|
| still | 0.2–2 s | off | 55.3% | −0.2 ±0.9 | 0.05% | +0.03 ±0.06 |
| 20 m/s | 0.2–2 s | off | 48.9% | +0.4 ±1.1 | 0.19% | −0.03 ±0.16 |
| still | 1–32 s | off | 54.3% | +0.6 ±0.7 | 0.13% | −0.07 ±0.17 |
| 20 m/s | 0.2–2 s | 0.5 s | 49.1% | −0.5 ±1.2 | 0.13% | +0.04 ±0.08 |
| still | 1–32 s | 5 s | 54.0% | +0.3 ±0.8 | 0.09% | +0.06 ±0.15 |

So on large meshes the design neither helps nor harms delivery measurably; its
gains are on new links and small meshes.

**Part B on these fields.** The *A₆ + B* column is Part B without §4's
relearning rule, and its −0.7 on still deep fields was worth chasing. On seeds
0–199 of that row, as the mean change per field in *working*, in points:

| compared | seeds 0–39 | seeds 40–199 | all 200 |
|---|---|---|---|
| A against today | +0.1 ±1.0 | 0.0 ±0.5 | 0.0 ±0.4 |
| B without relearning, against A | −0.7 ±0.4 | −0.3 ±0.3 | **−0.4 ±0.3** |
| B with relearning, against A | −0.8 ±0.4 | 0.0 ±0.4 | −0.2 ±0.3 |
| relearning against not | −0.1 ±0.2 | **+0.2 ±0.2** | **+0.2 ±0.1** |

The cost was real, and all of it was *weak link*: pairs routed over a link that
delivers under half its frames. Two explanations were tested:

- **A held direct link beats a better relay.** No. Using the held path only when
  nothing else is selectable gives identical results on every field, because
  Part A already sinks it below any newer path.
- **A held path learns its own silence as its interval.** Relearning removes
  about half the cost over all 200 fields and leaves none on seeds 40–199.
  Seeds 0–39, where the cost was first noticed, still show it.

§6.1's *A₆ + B* figures are the same with relearning. The rule was
chosen after seeing these fields, so decision 3 set a test on fresh ones:
seeds 200–399, *A + B* with relearning against A, paired by field, with a 95%
interval that stays above −0.5 points. In review round 2 it was run, from
`a-and-b-relearn.patch` in `e524075b` (the same harness reproduces every
0–199 figure above to the digit):

| compared, still deep fields, 0.5 s keep-alives | seeds 200–399 | all 400 |
|---|---|---|
| A against today | −0.1 ±0.5 | −0.1 ±0.3 |
| B without relearning, against A | −0.4 ±0.3 | −0.4 ±0.2 |
| B with relearning, against A | **−0.4 ±0.3** | **−0.3 ±0.2** |
| relearning against not | +0.1 ±0.2 | +0.1 ±0.1 |

On the fresh fields B with relearning is −0.38 ±0.30, an interval of −0.68 to
−0.08: it reaches below −0.5 and it excludes zero. **Part B fails its test and
is not built** (decision 3). As before, the lost pairs become *weak link*
(34.85% → 35.27% of pairs on those fields). The default and moving fields were
not re-run with relearning; it would not change the outcome.

What remains unexplained is why a held direct route leaves pairs on weak
links when no better path is in the table to beat it. One hypothesis, not
measured: the drop is what repairs those routes, since losing a route resets
this node's Trickle timer (design 33) and the fresh round lets a relay's path
be learned. wf-kah1 records it as the question a new proposal must answer.

### 6.5 Why 3 to sink and 6 to drop

Six was carried over from `main`'s drop budget and not justified until it was
swept. Changing only the sinking multiplier, points of delivery against today,
relay killed as in §6.2, then with nothing failing (`a` streams to `d` through a
good relay, 5% loss a hop, with a poor one at 30% beside it, 300 seeds):

| sink after | 12 s, 10% | 25 s, 20% | 400 s, 10% | nothing fails, first minute | later |
|---|---|---|---|---|---|
| 2 × | +1.5 ±0.8 | +1.3 ±1.0 | +2.3 ±2.0 | **−1.0 ±0.7** | **−0.3 ±0.2** |
| **3 ×** | +0.6 ±0.7 | −0.1 ±1.0 | +0.4 ±1.6 | +0.1 ±0.5 | +0.1 ±0.2 |
| 4 × | 0.0 ±0.7 | −1.0 ±0.9 | +0.5 ±1.5 | not run | not run |
| 6 × | −0.9 ±0.6 | −1.9 ±0.9 | +0.2 ±1.5 | +0.5 ±0.4 | +0.1 ±0.1 |

Sooner is better once a relay has died: against 6, 3 gains 1.5 ±0.3 and
1.8 ±0.5 points in the first two columns, and 8 (not in the table) loses 0.6 in
each. But 2 gives up a
healthy good relay for the poor one too readily, while 3 is level with today. It also changes next hops on still deep fields about 7% more
often than today, against 3% for 3. **Three is the smallest value tested that
costs nothing while everything works.** The multiplier has no effect on §6.1.
The sweep ran without the no-send-back rule; adding it to the row for 3 changes
no figure there.

The drop floor, with sinking at 6, as new links that lose their route and
working routes on deep fields 0–39 against the floor of 6:

| drop floor | 35% loss | 50% loss | still | 20 m/s |
|---|---|---|---|---|
| today | 34.2% | 40.0% | | |
| 3 × | 7.8% | 21.5% | +1.9 ±1.0 | +3.7 ±1.0 |
| 4 × | 7.0% | 19.2% | not compared | not compared |
| **6 ×** | 4.0% | 14.8% | 0 | 0 |
| 8 × | 3.5% | 12.5% | −0.8 ±0.6 | −1.2 ±0.6 |

This one is a real trade. A floor of 3 suits a mesh that moves, but it drops
mature routes in as little as half of today's time, which is against §2, and it doubles the
new links that go dark at 35% loss. Six keeps every mature route exactly as long
as today, so it stays. wf-fl3r holds the question of a lower floor for moving
meshes.

**Not measured:** real radios, contended Wi-Fi with retries (design 56), LoRa
schedules, and Part C.

## 7. Edge cases

- **The only route.** Nothing can outrank it, so it is used until `drop`.
- **The destination dies.** No path has newer news, so nothing sinks and all
  of them are dropped at `drop`. A young route to a dead node is reported for
  42 to 96 s on average instead of 9 to 72 s; a mature one for 152 to 153 s,
  as today. The Trickle reset that a lost route triggers (design 33) comes
  correspondingly later.
- **Sequence numbers wrap** and are compared as today, by signed wrapping
  difference.
- **An originator that restarts its counter** looks older on the paths that
  hear it first. A path is compared only once it is itself overdue, so a path
  that is being heard cannot be sunk by the old number.
- **Several interfaces.** One counter numbers every interface's OGM, so "one
  ahead" can be the same round heard on another radio. That is why the row
  asks for three intervals of silence and design 34's keeps asking for two
  numbers. §6.5's runs with nothing failing have this shape, a destination with
  one radio towards each relay, and 3 shows no cost there where 2 does.
- **A relay whose only path is back where the packet came from** drops it. On
  §6.4's fields that is at most 0.05% of packets, today's own drops at relays
  included.
- **No interface configured** (most engine unit tests): `i_max` is 1 s, `ramp`
  is at most 3 s, and today's term wins for any `est` of 0.5 s or more.
- **A neighbour on a different schedule.** `est` is learned from the neighbour,
  so the sinking rules and the `6 × est` drop floor follow its schedule. The cap in
  `ramp` does not: it is *our* longest `i_max`. A faster neighbour gets all of
  the benefit. A slower one gets less, because its gaps keep doubling past our
  cap, and there the wait falls back to today's. It is never shorter than
  today. §6.1's setup without keep-alives, our `i_max` at 32 s, 2 packets/s,
  400 seeds, new links that lose their route for more than a packet:

  | neighbour's `i_max` | 20% loss: today / A | 35% loss: today / A |
  |---|---|---|
  | 8 s | 8.2% / 0 | 14.8% / 0.2% |
  | 32 s | 21.0% / 1.8% | 31.8% / 6.0% |
  | 64 s | 24.8% / 7.8% | 40.8% / 15.8% |
  | 128 s | 31.8% / 17.0% | 51.5% / 29.8% |

  Part C keeps design 52's `3 × i_max`, which is ours too: a link to a
  neighbour more than about three times slower can be called quiet between two
  of its OGMs, today and after this. Closing both gaps takes the neighbour
  telling us its schedule (§9).
- **Overflow.** All arithmetic saturates in `u32`.

## 8. Migration, security, observability

**Migration.** No wire change. Every rule is the receiver's, so mixed versions
need nothing.

**Security.** Dropping a young route by jamming now takes three lost OGMs, not
one. Sinking a path takes a newer OGM, which on an authenticated mesh must
verify. On an open mesh anyone can forge an OGM, as today. Part C counts frames before authentication, like
the rest of its table; a burst of forged keep-alives can mark one link quiet
until its next OGM.

**Observability.** Nothing new is required: the reported next hop is the one
used, except by a relay for a packet that came from that very neighbour, whose
drop or detour gets a trace line. Showing each link's keep-alive cadence is wf-rhtj.

## 9. Alternatives considered

- **Keep designs 54 and 58 apart.** 54 alone costs up to 3.3 points after a
  relay dies, and neither says what a heard keep-alive does for a route.
- **Rank silent paths by how long they have been silent**, a literal gradual
  fade. Same benefit as Part A within noise, but it brought loops: 146 to 562
  packets against 0 (§3.2). Two steps plus "newer news" are enough.
- **Keep every path for six `i_max`** and let ranking do all the work. No
  outages at all at 20% and 35% loss, but a dead young route is held for
  192 s, and it costs slightly more than 54 after a relay dies.
- **Sink at 2, 4, 6 or 8 intervals, or drop at a floor of 3, 4 or 8** (§6.5).
- **Raise `MAX_MISSED_OGMS`.** Makes every mature dead path last longer to fix
  a fault confined to young ones.
- **Put the sender's interval in the OGM.** Exact, and the real fix for
  neighbours on slower schedules (§7). It is a wire change, so it gets its own
  design (wf-ogmi) rather than holding this one up. This design needs nothing
  from the sender and stays the fallback for one that does not say.
- **Ask neighbours to repeat an OGM when a route is lost.** The way to shorten
  §1's second fault for routes that really were lost. A new packet, so a
  separate design if §6.1's remaining outages turn out to matter.
- **Per-interface keep-alives in the engine** instead of Part C. Puts a
  per-link question in a table sized by originators.
- **Part B, with or without relearning** (§4, §6.4). With 5 s keep-alives it
  cuts new lossy links that lose their route from 5.8% to 0.8%, and it costs
  0.3 to 0.4 points of working routes on still deep fields. Holding the path
  only as a last resort changed nothing.

## 10. Decisions (merging accepts the recommendations)

1. **Sink at `3 × est` below any path with a newer number.** Recommended: the
   smallest value tested that costs nothing while everything works (§6.5).
2. **Drop at `max(6 × est, ramp)`**, tolerating two lost OGMs. Recommended. New
   routes on lossy links stop vanishing, and with decision 1 delivery after a
   relay dies is level with today or better (§6.2). A lower floor would suit
   moving meshes and is left to wf-fl3r.
3. **Do not build Part B** (a heard keep-alive keeps the direct route).
   Recommended. It was offered on a condition: on still deep fields 200–399
   with 0.5 s keep-alives, *working* for A + B against A, paired by field, has
   a 95% interval that stays above −0.5 points. Run in review round 2, it is
   −0.38 ±0.30 (§6.4), so it fails. wf-kah1 goes back to `draft` with the
   numbers, for Ben. What is given up: with 5 s keep-alives, new lossy links
   that lose their route stay at Part A's 5.8% (35% loss) and 15.8% (50%)
   instead of 0.8% and 5.5% (§6.1).
4. **Leave the engine's keep-alive budget at `3 × peak`.** Recommended. This
   declines a bug, wf-djrh: won't fix, by §4's measurement. Jitter can still
   make one lost keep-alive sink a live neighbour's paths until its next one.
5. **Part C as design 58 had it**, with the longer `6 × peak` budget.
   Recommended.
6. **A relay never sends a packet back to the neighbour it came from**, in all
   four relays: unicast, probes, credential packets and multicast (§3).
   Recommended. It removes every loop with keep-alives on in §6.2's mesh,
   including those `main` has today, at no cost in delivery. Longer loops on
   large meshes stay as they are today (§6.3).

## 11. Building it

Two PRs, each test-first, in either order:

1. **Part A**, completes `wf-q7ne`. `libs/batman/src/engine.rs` (`path_late`,
   `path_stale`, `is_stale`, the docs of `blend_interval_ms`, the four
   relays of §3's table), `lib.rs` (a constant for the 3, `MAX_MISSED_OGMS`'s doc).
   Tests:
   - one and two OGMs lost after three heard, with a real `TrickleTimer`:
     `next_hop` still answers;
   - the path is live at `drop` and gone 1 ms later;
   - a mature path's `drop` equals `6 × est`;
   - past `3 × est`, a path yields to one that is one number ahead, not to one
     on the same number, and is still used when alone;
   - §3.2's two nodes do not pick each other;
   - a relay whose best path is the packet's sender uses its next best path,
     even a sunk one, and drops the packet when it has none; the same for a
     probe and a credential packet;
   - a multicast destination whose only path is back leaves the list and is
     counted, while the other destinations are still forwarded;
   - a packet this node originates is not affected;
   - §6.3's longest loop, in `libs/wayfinder-test`, does not form;
   - a destination with one radio towards a good relay and one towards a poor
     one, on a backed-off schedule: one lost OGM does not move traffic to the
     poor one;
   - `drop` never falls below `6 × est`, for `est` up to `u32::MAX`.
2. **Part C**, completes `wf-d2rx`. `libs/wayfinder/src/link_quality.rs`,
   `lib.rs` (`handle_rx`), and design 58 §11's tests: 5 s keep-alives go quiet
   30 s after the last frame; one and two lost keep-alives with jittered gaps
   stay heard; keep-alives that stop while OGMs continue cost one quiet
   stretch; an overdue row relearns from scratch; one keep-alive, or a 0 ms
   gap, keeps today's rule. In `libs/wayfinder-test`, next to
   `a_quiet_fast_link_gives_way_to_lora_on_an_open_mesh`, traffic leaves a
   dead fast link within 31 s and returns when it recovers.

The prototype of A, with the rule in `handle_unicast` only, passes `libs/batman`'s 320 existing
tests unchanged.

Every part runs `just bench-alloc`, quotes the forwarding benches, and builds
`thumbv7em-none-eabihf`. Part C also measures the WL55 image and runs
`just stack-budget`. Part A re-runs §6.2 and the mobility sweep's loop ceilings
(`sim/tests/test_mobility_sweep.py`).

Follow-ups, from design 58: wf-9o5t (renew a next-hop proof early when its
link's keep-alives stop) and wf-rhtj (show each link's cadence).
