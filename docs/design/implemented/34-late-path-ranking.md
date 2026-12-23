# Design: rank a late path below the paths still delivering

**Status:** Implemented, with §9's recommended rule (accepted by Ben,
2026-12-21). Fixes #166. §11 has the measurements on the shipped code.

**Scope:** next-hop ranking in `BatmanEngine`
(`libs/batman/src/engine.rs`). No wire change, no new state, no new constant a
board has to size, and no change to path ageing, TQ values, the proof and
link-symmetry filters, keep-alives or Trickle.

## 1. Motivation

A path's TQ is the TQ of the last OGM that arrived on it. When a relay dies,
its path keeps that number until it ages out, six learned intervals later
(about 8 s in `sim/scenarios/failover.py`), while every live path takes a new
TQ with each OGM. Two things follow:

- A node stays on the dead relay until a live path's TQ happens to rank above
  the frozen one.
- A node that has moved goes back to the dead relay whenever the live path's
  TQ dips below the frozen one, or ties it and the dead path is later in the
  list.

On the field grid of `failover.py` only 0.39 of the packets sent in the 10 s
after the relay dies arrive, and 215 of 329 seeds show a node going back to
the dead relay, 405 times in all (§4's *today* row on the clean radio).

`sim/tests/test_failover.py::test_the_flap_back_to_a_dead_relay_stays_small`
pins this as a known defect.

## 2. Goals and non-goals

Goals:

- A path that has stopped delivering loses selection to one that still is,
  well before it ages out.
- A path heard within one and a half of its own learned intervals is never
  demoted, whatever other paths or frames say.
- A live path that misses one OGM is not demoted for it. On a lossy link that
  is the common case, and demoting for it is steady churn (§4). This must hold
  however many interfaces the originator has. A receiver does not know that
  number, so the rule cannot count missed OGMs in sequence numbers alone (§5
  says how close the design comes).
- A node with one path behaves as it does today.

Non-goals:

- Detecting a dead neighbour faster than its OGM cadence allows. Keep-alives
  do that, and they stay off by default.
- Changing when a path is removed. `MAX_MISSED_OGMS` still decides that.
- A live path that is heard rarely. It learns a long interval from its own
  gaps and keeps the TQ of the frames that got through, so it is never late.
  That needs a reception-ratio term, a separate design (#227; §5, §9).

## 3. Design

An eligible path `p` (not stale, and past the proof and link-symmetry filters)
is **late** when both hold:

1. **It is overdue on its own schedule.** `now - p.last_heard` is more than
   one and a half times `p.interval_estimate_ms`, or one and a half times the
   seed interval while the estimate is still zero.
2. **It has been passed.** Some other eligible path `q` holds a number at
   least two newer, and heard it more than one and a half of `p`'s intervals
   after `p` was last heard:
   `q.last_seqno.wrapping_sub(p.last_seqno) as i32 >= 2` and
   `q.last_heard - p.last_heard > p.interval_estimate_ms * 3 / 2` (again with
   the seed interval while the estimate is zero).

The second condition needs to show that `p` missed **two** of its rounds while
another path was delivering, not one. A live path on a lossy link misses single
OGMs all the time. A rule that demotes it for one miss demotes it when it
passes 1.5×, then promotes it again when its next copy arrives. That round trip
was most of the extra churn in the earlier one-behind draft (§4). A dead path
is caught one OGM later than with a one-miss rule, so detection is slower by
about one interval.

Each half of the second condition guards against a different way of
miscounting rounds:

- **The seqno half alone counts numbers, not rounds.** One counter numbers
  every interface's OGM, so a k-interface originator advances it k times a
  round (`libs/batman/src/engine.rs`, the doc comment on
  `blend_interval_ms`). Each interface's Trickle timer runs at its own phase
  (`jitter_seed`). Suppose a path hears only one of two interfaces, so it sees
  `N, N+2, N+4…`. If it misses `N+2`, a path via the other interface holds
  `N+3` by the time it is overdue, three ahead. The seqno test alone would
  then demote it for one miss, on every multi-homed originator. That was the
  previous draft's flaw.
- **The time half alone is fooled by jitter.** Trickle's gaps vary between
  half and one and a half intervals, and the peak-held estimate decays by 7/8
  a sample. So one missed round sometimes puts another path's next copy just
  past 1.5× of the estimate. On the single-interface grid the time test alone
  costs 1.8 extra lossy changes per run over the seqno test, two thirds of
  them round trips (§4). The seqno half removes them: with one interface, one
  miss is one number.
- **The time half is what makes it hold across interfaces.** A path that
  hears one interface is passed only by a copy that arrived more than 1.5 of
  its own intervals after it was last heard. Its own next copy is due within
  about two intervals, so after one miss the window for that is about half an
  interval wide, not the whole gap (§5).

"Behind" is read against any eligible path, not against the path heard most
recently, because arrival order and seqno order can disagree. A slow path that
lags by more than an interval (§5), or a copy learned from behind the
high-water (#176), can be heard last while carrying `N`, after a faster path
has delivered `N+2`. A dead path frozen at `N` must still count as behind then.

Selection then takes the maximum of this key over the eligible paths, a tie
still going to the later path:

```
(!keepalive_missed(p), !late(p), effective_tq(p))
```

It extends today's single `effective_tq(p)` key. `keepalive_missed` comes first:
a neighbour known to be silent must not outrank one that is only late.

It is a **ranking**, not a filter. A late path is still selected when nothing
better exists, so lateness can never take a route away, and
`refresh_selection`'s "route lost" signal (design 33) is unaffected.

`select_path` and `next_hop_unproven_ok` share the one key function, so
forwarding, the reported `best_next_hop`, the re-flood's `via` (design 29) and
the certificate-control plane cannot disagree about it. The re-flood still
clamps its advertised TQ to `effective_tq` of the chosen path; lateness changes
which path is chosen, never a TQ.

Both thresholds are `interval + interval / 2`, in saturating integer
arithmetic, and the lag is 2. All are crate constants, not configuration.
Condition 2 implies condition 1 whenever `q` was heard by now, which it always
was. Condition 1 stays in the rule because it is the guard §6 rests on, and
because it is the cheap test that skips the comparison for nearly every
path.

## 4. Measurements

A prototype is on `agent/routing/frozen-tq-prototype` (not for merge, at
`bb2f8ee3`), with the harness in `prototype/late_paths.py`, whose header says
how to run it and lists every mode. `prototype/round3.txt` and
`prototype/round4.txt` hold the raw rows below. Overdue is past `Q`
quarter-intervals. Mode `500 + Q` is one behind, and `600 + Q` is two behind
counted in numbers only (the previous draft). Mode `1000 + Q` is the design:
two behind, heard more than 1.5 intervals later. Mode 1006 is the design, 606
the previous draft, 506 the one-behind rule. Modes 0 and 606 were re-run for
round 4 and reproduced round 3's rows exactly.

The scenario is `failover.py`'s 3x4 grid with a 10 Hz team→HQ stream and
Trickle at 200 ms to 2 s. The relay carrying it is killed at 60 s and never
recovers. 330 seeds per row; the harness skips a seed with no multi-hop route
to kill, which leaves 328 to 330.

- **first 10 s**: mean delivery of packets sent in 60–70 s.
- **30 s**: the same over 60–90 s.
- **reroute**: median `Flow.restored_after(60)`.
- **went back**: times any node left the dead relay and then returned to it,
  summed over all seeds.
- **steady churn**: next-hop changes across the 11 nodes in 30–60 s, before
  anything fails, mean per run.
- **round trips**: of those, the pairs where a node returns to the next hop it
  just left within 4 s (two steady-state intervals). Each pair is two changes.
- **before**: delivery in 30–60 s.

Keep-alives are off, as by default, so the harness does not exercise the
`keepalive_missed` element of the key. Test 5 of §10 pins it.

"Clean" is the scenario's radio (`delivery_steepness` 1.0). "Lossy" is 0.3, the
channel model's default, with loss on every diagonal hop.

### The rule and its variants, on `main` with design 30 (#165)

| radio | rule | before | steady churn | round trips | first 10 s | 30 s | reroute | went back |
|---|---|---|---|---|---|---|---|---|
| clean | today | 0.998 | 42.8 | 18.3 | 0.389 | 0.791 | 7.7 s | 405 |
| clean | 1.25×, one behind | 0.998 | 48.8 | 20.6 | 0.860 | 0.950 | 1.2 s | 0 |
| clean | 1.5×, one behind (earlier draft) | 0.998 | 43.9 | 18.7 | 0.839 | 0.943 | 1.6 s | 0 |
| clean | 2×, one behind | 0.998 | 42.7 | 18.2 | 0.788 | 0.926 | 2.3 s | 87 |
| clean | 1×, two behind in numbers | 0.998 | 42.8 | 18.2 | 0.804 | 0.931 | 2.2 s | 0 |
| clean | 1.5×, two behind in numbers (previous draft) | 0.998 | 42.8 | 18.3 | 0.804 | 0.931 | 2.2 s | 0 |
| clean | **design**: 1.5×, two behind, heard 1.5 intervals later | 0.998 | 42.8 | 18.2 | 0.804 | 0.931 | 2.2 s | 0 |
| clean | 2×, two behind in numbers | 0.998 | 42.8 | 18.2 | 0.788 | 0.926 | 2.3 s | 84 |
| lossy | today | 0.791 | 55.4 | 22.0 | 0.274 | 0.588 | 16.1 s | 566 |
| lossy | 1.25×, one behind | 0.797 | 69.3 | 27.8 | 0.661 | 0.749 | 8.0 s | 16 |
| lossy | 1.5×, one behind (earlier draft) | 0.795 | 64.0 | 25.5 | 0.630 | 0.738 | 7.7 s | 21 |
| lossy | 2×, one behind | 0.795 | 58.0 | 23.2 | 0.581 | 0.723 | 9.8 s | 93 |
| lossy | 1×, two behind in numbers | 0.793 | 58.8 | 23.6 | 0.630 | 0.738 | 8.8 s | 7 |
| lossy | 1.5×, two behind in numbers (previous draft) | 0.793 | 58.0 | 23.3 | 0.617 | 0.732 | 9.1 s | 8 |
| lossy | **design**: 1.5×, two behind, heard 1.5 intervals later | 0.793 | 57.9 | 23.3 | 0.605 | 0.728 | 9.1 s | 9 |
| lossy | 2×, two behind in numbers | 0.793 | 56.7 | 22.7 | 0.587 | 0.724 | 9.3 s | 89 |

This run has more seeds than the earlier draft's and a different seed set, so
*today*'s went-back count (405 and 566) is higher than the 373 and 510 quoted
before. Every other figure is within noise of the earlier draft's.

Reading "behind" against the most recently heard path instead (mode 406) gave
the same figures as the any-path reading at 1.5×, one behind. The grid does not
produce the out-of-order case, so §10's test 8 is what separates the two.

### Against the alternatives, on `20b28b01` (before #165)

Here "behind" means one behind and is read against the most recently heard path
(mode 406), so its "1.5×, one behind" row is the earlier draft's rule. The
"seqno lag" rows are that test with no overdue condition.

| radio | rule | steady churn | first 10 s | 30 s | reroute | went back |
|---|---|---|---|---|---|---|
| clean | today | 44.5 | 0.384 | 0.791 | 7.7 s | 359 |
| clean | seqno lag > 1 | 44.5 | 0.804 | 0.931 | 2.2 s | 0 |
| clean | seqno lag > 2 | 44.5 | 0.675 | 0.887 | 4.1 s | 78 |
| clean | overdue 2.5×, alone | 44.5 | 0.743 | 0.910 | 3.1 s | 78 |
| clean | overdue 1.5×, alone | 44.8 | 0.844 | 0.944 | 1.6 s | 0 |
| clean | 1.5×, one behind | 44.8 | 0.844 | 0.944 | 1.6 s | 0 |
| lossy | today | 57.2 | 0.285 | 0.591 | 16.0 s | 487 |
| lossy | seqno lag > 1 | 61.3 | 0.648 | 0.745 | 7.6 s | 0 |
| lossy | overdue 1.5×, alone | 65.8 | 0.648 | 0.744 | 7.9 s | 15 |
| lossy | 1.5×, one behind | 65.6 | 0.650 | 0.745 | 8.2 s | 14 |

### A slower OGM schedule

Trickle at 400 ms to 4 s, same grid and seeds, on current `main`. The round
trip window stays 4 s, which is one interval here, so the round-trip column
undercounts.

| radio | rule | before | steady churn | round trips | first 10 s | 30 s | reroute | went back |
|---|---|---|---|---|---|---|---|---|
| clean | today | 0.997 | 22.1 | 8.1 | 0.302 | 0.649 | 7.9 s | 361 |
| clean | 1.5×, one behind | 0.997 | 22.5 | 8.1 | 0.860 | 0.946 | 1.7 s | 0 |
| clean | **design** | 0.997 | 22.1 | 8.1 | 0.689 | 0.889 | 4.1 s | 0 |
| lossy | today | 0.794 | 26.8 | 9.1 | 0.235 | 0.455 | 19.6 s | 449 |
| lossy | 1.5×, one behind | 0.796 | 32.4 | 11.0 | 0.619 | 0.732 | 8.5 s | 10 |
| lossy | previous draft | 0.796 | 28.4 | 9.7 | 0.529 | 0.700 | 9.7 s | 13 |
| lossy | **design** | 0.796 | 28.3 | 9.7 | 0.517 | 0.694 | 9.9 s | 10 |

On the clean radio the design and the previous draft give the same row here.
Waiting for a second missed OGM costs 2.4 s on the clean radio (reroute 4.1 s
against 1.7 s) and 1.4 s on the lossy one (9.9 s against 8.5 s). The design
still removes 73% of the one-behind rule's extra churn (+1.5 changes against
+5.6).

### What the steady churn is

Most next-hop changes today are already round trips: 37 of 43 changes on the
clean radio and 44 of 55 on the lossy one. They come from per-OGM TQ jitter.
Selection has no hysteresis by decision (#117, one rule for forwarding and for
the report), and that is outside this design.

The one-behind rule added 8.6 changes per run on the lossy radio, and 7.0 of
them (3.5 pairs) were round trips. The harness confirms the mechanism the
review proposed. A live path misses one OGM, passes 1.5× while one behind a
path that got that OGM, is demoted, and is promoted again when its next copy
arrives. So 81% of the extra churn was a flip and a flip back within about one
interval. The rest is noise-level lasting moves.

Requiring two missed rounds removes it. The design adds 2.5 changes per run
on the lossy radio, essentially all of them round trips (1.3 pairs), and none
on the clean one. A path that misses two OGMs in a row while another path gets
both is either dead or much worse than that path, and moving off it then is
the point of the design.

### Counting the two rounds

These rows compare ways of counting the second missed round. All are overdue
at 1.5×, on the grid and schedule of the first table. "Heard k later" means
the newer number was heard more than k of the path's own intervals after the
path was last heard.

| radio | second condition | mode | steady churn | round trips | first 10 s | reroute | went back |
|---|---|---|---|---|---|---|---|
| clean | two behind in numbers (previous draft) | 606 | 42.8 | 18.3 | 0.804 | 2.2 s | 0 |
| clean | newer, heard 1 later | 706 | 43.8 | 18.6 | 0.838 | 1.6 s | 0 |
| clean | newer, heard 1.5 later | 806 | 43.8 | 18.6 | 0.806 | 2.2 s | 0 |
| clean | newer, heard 2 later | 906 | 42.7 | 18.2 | 0.672 | 4.1 s | 87 |
| clean | **design**: two behind, heard 1.5 later | 1006 | 42.8 | 18.2 | 0.804 | 2.2 s | 0 |
| lossy | two behind in numbers (previous draft) | 606 | 58.0 | 23.3 | 0.617 | 9.1 s | 8 |
| lossy | newer, heard 1 later | 706 | 62.2 | 25.0 | 0.630 | 8.4 s | 22 |
| lossy | newer, heard 1.5 later | 806 | 59.8 | 24.0 | 0.603 | 8.4 s | 19 |
| lossy | newer, heard 2 later | 906 | 56.6 | 22.4 | 0.525 | 9.8 s | 83 |
| lossy | **design**: two behind, heard 1.5 later | 1006 | 57.9 | 23.3 | 0.605 | 9.1 s | 9 |

Every node in this grid has one interface, so the design and the previous
draft cannot differ here except through jitter. Within noise, they do not. The
time tests alone show what the seqno half is for:

- At 1 interval, a single miss is often enough: it reroutes like the one-behind
  rule and churns like it.
- At 1.5 intervals, 1.9 changes per run remain over the design on the lossy
  radio.
- At 2 intervals, the churn is gone, but so is half the clean-radio gain:
  reroute takes 4.1 s and 87 returns to the dead relay come back.

**The two-interface case is not measured.** The harness has a two-interface
grid (`TWO_IF=1`): a second channel of 500 m that reaches each node's
orthogonal neighbours but not its 636 m diagonals. On main, that grid delivers
0.39 in 30–60 s before anything fails, against 0.999 when the second channel
reaches everybody or nobody. That is a routing bug of its own, filed as #190.
Until it is fixed, a late-path rule measured on that grid would be measuring
#190. §5 gives the argument for the multi-homed case instead, and §10's test
11 pins it.

### What a next-hop change costs

None of the following is changed by a different next hop toward another
originator:

- **Trickle and airtime.** A changed next hop does not reset Trickle
  (`libs/batman/CLAUDE.md`, the Trickle entry), so no OGM is sent for it.
- **The pairwise replay guard.** A node has one directed-frame send counter
  for all recipients, and a receiver keeps its window per sender
  (`libs/wayfinder/src/auth/mod.rs`, `send_counter`). The frames a new next hop
  receives are a subsequence of one increasing sequence, so a switch never
  looks like a replay.
- **Next-hop proof and link symmetry.** Only neighbours already proven and, on
  an open mesh, already shown to hear us are eligible (§3). Selection reads
  that state and never feeds it, so a switch starts no challenge and does not
  change design 30's evidence.
- **Alarms.** No alarm kind watches next-hop changes. The dashboards show the
  current next hop, so a flip shows only as the value changing between two
  reads.

What a flow sees, in 30–60 s on the lossy radio:

| rule | delivery | reordered packets per run | mean latency | p99 latency |
|---|---|---|---|---|
| today | 0.791 | 0.00 | 120.1 ms | 159.1 ms |
| 1.5×, one behind (earlier draft) | 0.795 | 0.03 | 120.7 ms | 154.5 ms |
| **design** | 0.793 | 0.00 | 120.6 ms | 162.1 ms |

"Reordered" counts packets that arrived after a later-numbered one, out of
about 300 sent. No row differs measurably. The sim delivers almost nothing out
of order in any row, so it says little about reordering on hardware. There,
each switch from a longer path to a shorter one can reorder at most the packets
in flight on the old path, which is the latency difference times the send
rate. The design makes about 5% more switches than today, so it adds about 5%
to that exposure. The one-behind rule added 16%.

## 5. Correctness and edge cases

- **One path.** Nothing is newer than it, so it is never behind, and a ranking
  of one picks it anyway.
- **Everything quiet** (an originator gone). Paths that all received the
  last round hold the same number, so none is behind, however long the
  silence. A path that missed only that round was passed by a copy heard about
  one interval after its own last one, not 1.5, and on one interface it is one
  number behind, not two. A path that missed two rounds others received ranks
  below them.
- **Trickle backoff.** The next gap is twice the last, so a path passes 1.5×
  while on schedule. With one interface, the copies other paths hear in that
  gap are one number ahead at most, so nothing is passed. With several, see
  the next item.
- **A multi-homed originator.** One counter numbers every interface's OGM, and
  each interface runs its own Trickle phase. A relayed path sees every number,
  since a relay re-floods each new high-water number on all its interfaces. The
  path that sees only some of the numbers is a direct one to a neighbour that
  reaches us on only some of its media. Take such a path `p` that hears only
  interface A, heard last at `t`, with interval `I`:
  - *On schedule,* it is one or more numbers behind for ever (#164's shape),
    but every copy that passes it was heard within one round of `t`. It is
    never late.
  - *One missed OGM.* Its next copy is due at about `t + 2I`. By `t + 1.5I` the
    seqno half already holds: two interfaces make it three behind. So `p` is
    demoted only if some other path hears a newer copy, from another
    interface, between `t + 1.5I` and `p`'s next copy, which is a window of
    about half a round. It is promoted again when that copy arrives, half a
    round later at most. The previous draft demoted `p` on every miss. The
    design demotes it on the misses where another interface's phase falls in
    that window, which is roughly half of them or fewer, and for a shorter
    time.
  - *A Trickle doubling* is the same window, at the same odds, once per
    doubling. Once the interval reaches `i_max`, doublings stop.
  - *Two missed OGMs,* while another interface delivers, make `p` late, as they
    should.

  Ruling out the residual needs either the originator's interface count, which
  a receiver does not have, or a later time bound. "Heard 2 later" (mode 906)
  is that bound. On every originator, single- or multi-homed, it gives up half
  the clean-radio gain and brings back 87 returns to the dead relay (§4). So
  the residual is accepted. It is not measured, because the two-interface grid
  is broken on main (#190).
- **Paths with different cadences** (a LoRa path beside a Wi-Fi one). Each is
  judged by its own interval. A dead slow path is found late later than a
  dead fast one, in proportion.
- **A restarted originator** counts from a low number. A path whose
  neighbour has delivered nothing since still holds the old, higher number.
  Nothing compares as newer than it, so it ranks by TQ as it does today, and it
  ages out as today. A path delivering the new numbers can look behind that
  old one, but the old one was heard before the restart, so never more than
  1.5 intervals *after* the live path. The live path is therefore never late
  against it. The previous draft let a live path that missed an OGM yield to
  the pre-restart path. The time half removes that case.
- **Wrap.** The comparison is wrapping and signed, as the engine's other
  per-path comparison is, so `1` is two ahead of `u32::MAX`. Numbers more
  than half the space apart have no consistent order, but only an overdue
  path is ever affected.
- **A new path** with no interval estimate uses the seed interval, so it is
  not late early.
- **The cached report.** Lateness depends on time, so `best_next_hop` can lag
  `next_hop` until the originator's next OGM or the next `purge_stale`, as a
  lapsed proof already does. `purge_stale` recomputes every record on each
  tick. No second selection rule is introduced (#117).
- **Loops.** Selection can move to an alternate earlier than today. Design
  29's guards apply unchanged: a re-flood describes the path the node forwards
  on, and `PrevSender` drops a copy that routes back through the receiver, so
  such a path stops being refreshed. It becomes late only if another path
  is still delivering: lateness is a ranking, so a frozen loop path that is
  the best one left keeps selection until it ages out, as today. The reroute
  sweep's seed 1 (#166, from the ml-engineer) shows such a loop:
  `next_hop(n8, n9) = n7` and `next_hop(n7, n9) = n8` from 26.5 s to 39.5 s,
  both at a flat TQ of 94. Rerunning that seed on `main` at `4d2cc2f` and
  reading both nodes' originator records for n9 every 0.5 s shows what held
  them:
  - The loop paths are frozen. n8's path via n7 holds seqno 26, heard at
    26.4 s (interval 3,559 ms). n7's path via n8 holds seqno 25, heard at
    24.8 s (interval 4,068 ms). Neither moves until 39.1 s, because each
    node's re-flood names the other as previous sender and is dropped.
  - Both nodes kept live paths via n0 (and n4, n5) the whole time. Their
    numbers advance from 28 to 33 between 30.3 s and 37.2 s, at TQ 74 falling
    to 54, below the frozen 94.
  - The loop ended at 39.5 s because the path via n0 climbed back to TQ 99,
    not because anything aged out.

  So this is the frozen path the design is for, not a loop it misses. Under
  §3, n7's path via n8 is late at 31.7 s, when the path via n0 delivers seqno
  29, four numbers newer and 6.9 s after 24.8 s (more than 1.5 × 4,068 ms).
  n8's path via n7 is late between 31.7 s and 32.8 s, when the path via n0
  delivers seqno 29 or 30 more than 1.5 × 3,559 ms after 26.4 s. The loop
  would last about 5 s instead of 13. Whether the TQ 54–74 path via n0 then
  carries the stream is the measurement §10's rerun takes. The other
  measurements above do not count loops.
- **A live path that is heard rarely** (out of scope, filed as #227; see §9).
  Each path learns its interval from the gaps between
  the OGMs it *hears* (`blend_interval_ms`, peak-held). A link that delivers
  one OGM in three therefore learns at least about three times the
  originator's interval (its longest recent run of misses sets it), and is
  rarely overdue on it. Its TQ is `min(ogm.tq - 10, local quality)`, and
  local quality is the signal strength of the frames that got through
  (`normalize_quality`). Nothing in it counts the frames that did not. So a
  20 % link keeps a TQ like a clean one's, and wins whenever the clean path's
  TQ dips below it. The reroute sweep's seed 0 (#166) is this case. n4's direct
  path to n11 has noiseless delivery 0.16–0.22. It holds seqno 24 at TQ 137
  with a 5,950 ms interval from 29 s to 33 s, while the three-hop path via n10
  moves from 24 to 27 at TQ 117 to 135. The direct path was heard at most a
  few seconds before 29 s, so it is never more than 1.5 × 5,950 ms past its
  last OGM in that window, and this design never calls it late. Delivery on that flow over 30–40 s is
  0.62, all of the loss on the direct hop. The fix is a reception-ratio term
  in the path's rank, which §8 sets aside as BATMAN-IV's receive window. It is
  a new metric term with its own trade-offs, so it is a separate design, not a
  widening of this one.

## 6. Security

A late verdict needs the victim path to be overdue by the node's own clock, so
**no frame can demote a path heard within 1.5 of its intervals**. The time
half of condition 2 cannot be bought with a frame either. An injected copy is
heard when it arrives, so it is more than 1.5 intervals after the victim's last
copy only if the victim is already overdue. This is why a seqno lag alone is
rejected: with it, one injected or replayed copy with a newer number could
demote every honest path at once.

What an attacker can still do is keep its own path from being late by
continuing to send on it, which it can already do to keep that path alive. On
an authenticated mesh the number must come from a signed OGM, and only proven
neighbours are eligible. On an open mesh a forger can already advertise TQ 255.
During an interval doubling, a forged newer number can make an honest path look
behind. That is again within what forging TQ already achieves.

## 7. Mixed versions, footprint, observability

- Nothing changes on air. Old and new nodes mix freely, and each ranks its own
  paths.
- No new state: `last_heard`, `last_seqno` and `interval_estimate_ms` are
  already in `NeighborStats`. `CentralRouter`'s size is unchanged.
- `select_path` compares each overdue path with at most three others (paths are
  capped at four), two integer comparisons each. The implementation runs
  `just bench-alloc` and quotes `just bench-against main` for the receive and
  forward benches.
- No new metric. What an operator needs is the next hop in use, which the
  routing table already reports from this same selection.

## 8. Alternatives considered

- **Seqno lag alone.** As good in the sim at lag 2 (the "lag > 1" row), but
  wrong off it: a multi-homed originator makes live paths lag by up to one less
  than its interface count, which a receiver does not know, and §6's injection
  problem. At lag 3 it gives up much of the gain. The design is this test at
  lag 2, with a time bound as the guard and as the round counter.
- **One behind** (this design's earlier draft, at 1.5×). Reroutes 0.6 s sooner
  on the clean radio (1.6 s against 2.2 s) and delivers 0.839 against 0.804
  in the first 10 s. On the slower schedule the gap is 1.7 s against 4.1 s. It
  costs 8.6 extra next-hop changes per run on the lossy radio, 81% of them
  round trips (§4), against 2.5 for the design. It also leaves more returns to
  the dead relay on the lossy radio (21 against 9).
- **Two behind in numbers only, overdue at 1.5×** (the previous draft).
  Measures as the design on the single-interface grid. But it demotes a path
  that hears only one of a multi-homed originator's interfaces on every missed
  OGM, and lets a live path yield to a pre-restart one (§5).
- **A newer number heard later, without the seqno half** (modes 706 to 906).
  At 1 or 1.5 intervals, a single miss under Trickle jitter is often enough,
  and on the lossy radio it costs 4.3 or 1.9 changes per run over the design.
  At 2 intervals, the clean-radio reroute goes from 2.2 s to 4.1 s and 87
  returns to the dead relay come back (§4).
- **Overdue at 1× and two behind in numbers.** Measures as the previous draft,
  within noise. It would let a frame demote a path heard within 1.5 of its
  intervals, which §2 rules out, for no measured gain.
- **Overdue 1.5× and at least one seed interval.** The seed interval is the
  largest `i_max`, which is the steady-state interval, so this is at least 2×
  in steady state and longer just after a Trickle reset, when the learned
  interval is short. 2× already leaves 84 to 93 returns to the dead relay, so
  this was not run separately.
- **Overdue alone, at 1.5×.** Measures as one behind does. It would demote a
  path during a quiet spell when no other path has anything newer, in favour of
  one that merely has a longer interval. The second condition costs a few
  comparisons and rules that out.
- **Behind the most recently heard path.** One comparison per path, and it
  measures the same, but it misses a dead path whenever the last copy to arrive
  is an old one (§3).
- **Overdue at 2.5×.** Safe through a doubling by itself, but 78 returns to
  the dead relay remain.
- **Remove the path sooner** (a smaller `MAX_MISSED_OGMS`). Removal is not
  reversible and a lost route resets Trickle. Six intervals is what covers
  Trickle's backoff.
- **Decay TQ with age.** Changes the number that is advertised and compared
  across hops, and so design 29's clamp. A ranking bit changes only the local
  choice.
- **BATMAN-IV's receive-window TQ.** A different metric, with per-neighbour
  state the board profiles would have to carry.
- **Turn keep-alives on by default.** Costs airtime on every link all the
  time.

## 9. Decision for Ben

**Accepted as recommended (Ben, 2026-12-21).**

Two things: the rule, and whether the steady churn that remains is acceptable.
**Recommended: overdue at 1.5×, and passed by a path two numbers ahead that
was heard more than 1.5 intervals later.** Figures are from §4's first two
tables, on the single-interface grid. Churn is the extra next-hop changes per
run over today, with the share of them that are round trips. The last column
says what happens on one missed OGM to a path that hears only one of a
multi-homed originator's interfaces (§5). It comes from the argument there,
not from a measurement (#190).

| rule | reroute clean / lossy | first 10 s clean / lossy | went back clean / lossy | extra churn clean | extra churn lossy | multi-homed path, one miss |
|---|---|---|---|---|---|---|
| today | 7.7 s / 16.1 s | 0.389 / 0.274 | 405 / 566 | — | — | kept |
| 1.25×, one behind | 1.2 s / 8.0 s | 0.860 / 0.661 | 0 / 16 | +6.0 (+14%) | +13.9 (+25%) | demoted every time |
| 1.5×, one behind | 1.6 s / 7.7 s | 0.839 / 0.630 | 0 / 21 | +1.1 (+3%) | +8.6 (+16%), 81% round trips | demoted every time |
| 2×, one behind | 2.3 s / 9.8 s | 0.788 / 0.581 | 87 / 93 | 0 | +2.6 (+5%) | demoted when jitter pushes its next copy past 2× |
| 1.5×, two behind in numbers (previous draft) | 2.2 s / 9.1 s | 0.804 / 0.617 | 0 / 8 | 0 | +2.6 (+5%) | demoted every time |
| 2×, two behind in numbers | 2.3 s / 9.3 s | 0.788 / 0.587 | 84 / 89 | 0 | +1.3 (+2%) | demoted when jitter pushes its next copy past 2× |
| newer, heard 1.5 later | 2.2 s / 8.4 s | 0.806 / 0.603 | 0 / 19 | +1.0 (+2%) | +4.4 (+8%) | demoted for at most half a round, on about half the misses or fewer |
| newer, heard 2 later | 4.1 s / 9.8 s | 0.672 / 0.525 | 87 / 83 | 0 | +1.2 (+2%) | kept |
| **design**: two ahead, heard 1.5 later | 2.2 s / 9.1 s | 0.804 / 0.605 | 0 / 9 | 0 | +2.5 (+5%), all round trips | demoted for at most half a round, on about half the misses or fewer |

The recommended rule keeps nearly all of the reroute gain: 7.7 s to 2.2 s
clean, and 16.1 s to 9.1 s lossy. It gives up 0.6 s clean against the
one-behind rule, which is one more missed OGM before moving. In exchange it
removes 71% of the extra steady churn on the lossy radio. Its returns to the
dead relay there are 9, against 8 for the previous draft, which has the fewest
in the table. What is left is +5%: 2.5 changes per run, about one flip and
flip back per node every four minutes. §4 shows
that a change costs no Trickle reset, no airtime and no auth state. In the sim
it costs no measurable delivery, reordering or latency either. On hardware,
the exposure is reordering across paths of different length, about 5% more
often than today.

On the single-interface grid it measures the same as the previous draft. It
differs off that grid:

- A multi-homed originator's one-interface paths are no longer demoted on
  every missed OGM. A residual remains: §5's half-round window. Removing that
  means "heard 2 later", which costs every originator 1.9 s of clean reroute
  and 87 returns to the dead relay. The residual is the better trade.
- A live path no longer yields to a pre-restart one.

The cost of waiting for a second missed round is one more interval before a
dead path is demoted, and it grows with the interval. On §4's slower schedule
(400 ms to 4 s) it is 4.1 s against 1.7 s on the clean radio, and 9.9 s
against 8.5 s on the lossy one. Both are still well ahead of today's 7.9 s and
19.6 s. That schedule shows the same churn trade: +6% for the design and +21%
for one behind on the lossy radio.

The one-behind rules buy 0.4 to 0.6 s on the clean radio at the default
schedule, and up to 2.4 s on the slower one, for three to five times the
churn. The 2× rules give up returns to the dead relay to save about one
change per run. Neither is worth it.

What this design does not fix: a path that is alive but heard rarely keeps a
TQ like a clean path's and an interval that makes it never late (§5). On the
reroute sweep it is the largest single cause of loss before anything fails:
of the 259 packets lost before the failure on seeds 0–39 (#166), 134 were lost
on marginal links the route had moved onto. Seed 0 is the one traced to this
mechanism; the rest are attributed to it by that symptom. Widening this rule to catch it would mean
judging a path by another path's interval, which breaks §5's
different-cadence case. Recommended: ship this design for dead and frozen
paths, and treat the rarely-heard path as its own bug, fixed by a
reception-ratio design (#227).

What this design does fix that the measurements above do not count: the
reroute sweep's seed 1 loop (§5), 46 of the 259 packets. Both nodes held a
live path via n0 throughout, so the frozen loop paths become late at about
32 s and the 13 s loop shortens to about 5 s.

Ben to confirm: the rule (recommended above), and that +5% steady churn on
the lossy radio, plus the unmeasured multi-homed residual, is acceptable.

## 10. Implementation

Tests first, in `libs/batman`'s `engine_tests.rs`:

1. A path that has missed two rounds, while a live path delivered both,
   loses to that live path even when the live path has a lower TQ.
2. It is still selected when it is the only path.
3. An overdue path that is not behind keeps selection (everything quiet).
   A path that missed a single OGM on one interface keeps selection: the
   passing copy was heard within 1.5 of its intervals, and it is one number
   behind.
4. A path two behind that is not overdue keeps selection. A path two behind
   whose passing copy was heard within 1.5 of its intervals after it keeps
   selection too, even once it is overdue.
5. A keep-alive-missed path ranks below a late one.
6. It wins selection back when its next OGM arrives.
7. The cached `best_next_hop` matches `next_hop` after `purge_stale`.
8. The most recently heard path carries an older number than another eligible
   path, two ahead of it: an overdue path holding that same older number is
   still late.
9. Wrap: a path at `u32::MAX` is two behind one at `1`, and not the reverse.
   A path at `u32::MAX` is only one behind one at `0`, so keeps selection.
10. A restarted originator: a path holding the old, higher number, heard
    before the restart, never makes a live path late, even one that has missed
    an OGM. Nothing is newer than the old path, so TQ decides between them.
11. A two-interface originator, `A` and `B`, each with its own Trickle phase.
    Path `p` hears only `A`, and path `q` hears both. `p` misses one `A` OGM.
    While every `B` copy `q` hears is within 1.5 of `p`'s intervals after
    `p.last_heard`, `p` keeps selection, although it is three numbers behind.
    A `B` copy heard later than that demotes `p`, and `p`'s next `A` copy
    promotes it again. If `p` misses a second `A` OGM, it is late. The test
    pins §5's residual window, rather than claiming there is none.

Then in `sim/tests/test_failover.py` (outside the routing lane, so the PR waits
for Ben): raise the flap-back bound from 0.8 to 0.9, as its comment asks, and
update `failover.py`'s prose where it says only age-out detects a dead relay.
`www/sim/data` needs regenerating (#171 already covers that).

The PR also reruns `sim/scenarios/reroute_sweep.py` on seeds 0 and 1 (§5) and
quotes the 30–40 s delivery for both flows: seed 0 should not move (it is the
rarely-heard path this design leaves alone), and seed 1's n8 ↔ n7 loop should
end at about 32 s rather than 39.5 s (§5).

Files:

- `libs/batman/src/engine.rs`: `select_path`, `next_hop_unproven_ok`, a shared
  key function, the constants.
- `libs/batman/CLAUDE.md`: step 4 of OGM processing.
- This doc: move to `implemented/`.

## 11. Measured on the shipped code

`main` at `0084d01a` against the same tree with this rule, paired by seed, 95%
bootstrap intervals over fields.

| | `main` | with this rule |
|---|---|---|
| `failover.py`, seeds 0–59: median time to reroute | 5.4 s | 1.8 s |
| … worst | 9.0 s | 2.4 s |
| … delivered in the 10 s after the relay dies | 48.0% | 84.2% |
| `reroute_sweep.py`, seeds 0–59, the flows `main` picks: delivered after the failure | 62.5% | 67.6% (+2.8 to +7.4 points) |
| … delivered in the 10 s before it | 86.3% | 85.7% (−2.2 to +0.9) |
| no failure, 8 random flows, 60 default fields | 83.3% | 83.6% (−0.1 to +0.7) |
| no failure, 60 of the sweep's fields | 77.2% | 77.1% (−0.7 to +0.6) |
| no failure, 60 fields with lasting fades (design 57) | 76.5% | 76.4% (−0.7 to +0.3) |
| no failure, 60 deep fields (three to seven hops), nothing moving | 52.6% | **51.8% (−1.4 to −0.3)** |
| no failure, 60 deep fields, movers at 20 m/s | 49.9% | 49.9% (−0.9 to +0.8) |

So the gain is after a failure. Steady delivery does not move by an amount
these runs can tell from zero, except on still deep fields, where the rule
**costs 0.9 points**. §4 measured no such cost, on a grid with one radio model.
The extra losses are on the air, not in loops: 48.1% of packets against 47.3%.

**Loops rise on deep fields.** Share of reachable pairs whose next hops form a
loop at the moment they are sampled (`mobility_sweep.py`, seeds 0–39):

| | `main` | with this rule |
|---|---|---|
| default, still / 20 m/s | 0.010% / 0.016% | 0.012% / 0.018% |
| deep, still | 0.133% | 0.160% |
| deep, 20 m/s | 0.090% | 0.185% |
| deep, 20 m/s: next hop out of reach | 1.06% | 0.67% |

Next hops that are gone fall by 0.39 points and loops rise by 0.10. A
hypothesis, not checked: a node that leaves a dead path sooner more often picks
a neighbour whose own route has not caught up yet. Packets that loop go from 0.09% to
0.17% on the moving deep fields. `MOVING_LOOP_CEILING` for deep fields was
raised from 0.10% to 0.25% for this.

Two of §10's predictions for the sweep's 30–40 s window did not hold:

- **Seed 0 moved**, from 94% to 80% (3 packets lost of 50, then 10), six of them on
  marginal links the route had moved onto. That is the rarely-heard path of
  #227, met on a different run of the field.
- **Seed 1 has no loop left to shorten.** `main` no longer loses any packet to
  one there. Its flow delivers 44% on `main` and 58% with this rule, lost on
  marginal links.

Across the 58 flows, packets lost before the failure on marginal links go from
233 to 273 and those lost to fading from 164 to 141.

**Where radios share the air and retry (design 56).** Everything above has no
contention. The same rule with 6 Mb/s Wi-Fi radios (`WIFI_6M`, arrival timing),
delivery, on `main` at `6d88d6e3`:

| | `main` | with this rule |
|---|---|---|
| no failure, 60 default fields | 99.3% | 99.6% (−0.0 to +0.5) |
| no failure, 60 still deep fields | 92.8% | **91.1% (−2.5 to −0.7)** |
| no failure, the 12-node grid of `tests/parity/grid.json`, 200 seeds | 94.4% | 92.2% (−4.4 to +0.0) |
| the sweep's fields, relay dies, 98 flows: in the 10 s before | 99.5% | 98.6% (−2.0 to +0.1) |
| … after it | 77.9% | **90.3% (+9.9 to +14.9)** |
| … median time to restore | 13.2 s | 4.1 s |

The steady cost is mostly wf-qbii: nodes that hear an advert together repeat it
together, and hidden from each other they bury each other's copies. With every
frame held back a random 0 to 5 ms, the grid delivers 99.1% on `main` and 99.2%
with this rule, and the deep fields 95.6% and 95.0% (−1.2 to −0.0). A
hypothesis, not checked: a neighbour whose copies are buried looks late, so
this rule leaves a path that still carries data.

**Decision for Ben: the two costs.** §9 was accepted on a grid that showed no
steady cost. The 0.9 points on still deep fields and the extra loops on moving
ones are new. Design 41 has since been built on top of this rule and measured
(#502, its §11). With both, still deep fields deliver 53.6%, against 52.6% on
`main` and 51.8% with this rule alone. Loops do not come back down: they rise
further, to 0.33% on moving deep fields (wf-l00p).

- **A. Ship this now.** A dead relay stops costing 5 s today (13 s on contended
  Wi-Fi). Still deep fields deliver 0.9 points less, or 1.6 on contended
  Wi-Fi until wf-qbii is fixed (about 0.6 after).
- **B. Hold this until wf-qbii is fixed.** Nothing is worse off in between, and
  a dead relay keeps costing what it does until then.

**Recommended: A.** The gain after a failure (48% to 84% over 10 s, 78% to 90%
on contended Wi-Fi) is far larger than the cost, which falls on deep fields.
On contended Wi-Fi the wf-qbii fix should remove most of it. #502 is a separate choice: its own
§11 now recommends waiting. Neither option brings the loops down; that is wf-l00p.
