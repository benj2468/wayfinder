# Design: rank a late path below the paths still delivering

**Status:** Proposed. Fixes #166. §9 has one decision for Ben, with a
recommendation.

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
after the relay dies arrive, and 198 of 299 seeds show a node going back to
the dead relay (§4's *today* row on the clean radio).

`sim/tests/test_failover.py::test_the_flap_back_to_a_dead_relay_stays_small`
pins this as a known defect.

## 2. Goals and non-goals

Goals:

- A path that has stopped delivering loses selection to one that still is,
  well before it ages out.
- A path heard within one and a half of its own learned intervals is never
  demoted, whatever other paths or frames say.
- A node with one path behaves as it does today.

Non-goals:

- Detecting a dead neighbour faster than its OGM cadence allows. Keep-alives
  do that, and they stay off by default.
- Changing when a path is removed. `MAX_MISSED_OGMS` still decides that.

## 3. Design

An eligible path `p` (not stale, and past the proof and link-symmetry filters)
is **late** when both hold:

1. **It is overdue on its own schedule.** `now - p.last_heard` is more than
   one and a half times `p.interval_estimate_ms`, or one and a half times the
   seed interval while the estimate is still zero.
2. **It is behind.** Some other eligible path `q` holds a newer number:
   `q.last_seqno.wrapping_sub(p.last_seqno) as i32 > 0`.

"Behind" asks for any newer number, not for the number of the path heard most
recently, because arrival order and seqno order can disagree. A slow path that
lags by more than an interval (§5), or a copy learned from behind the
high-water (#176), can be heard last while carrying `N`, after a faster path
has delivered `N+1`. A dead path frozen at `N` must still count as behind then.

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

The threshold is `interval + interval / 2`, in saturating integer arithmetic.
It is a crate constant, not configuration.

## 4. Measurements

A prototype is on `agent/routing/frozen-tq-prototype` (not for merge), with the
harness in `prototype/late_paths.py`, whose header says how to run it. Mode
506 is the design; 505 and 508 are it at 1.25× and 2×.

The scenario is `failover.py`'s 3x4 grid with a 10 Hz team→HQ stream. The
relay carrying it is killed at 60 s and never recovers. About 300 seeds per
row; the harness skips a seed with no multi-hop route to kill.

- **first 10 s**: mean delivery of packets sent in 60–70 s.
- **30 s**: the same over 60–90 s.
- **reroute**: median `Flow.restored_after(60)`.
- **went back**: times any node left the dead relay and then returned to it.
- **steady churn**: next-hop changes across the 11 nodes in 30–60 s, before
  anything fails, mean per run.
- **before**: delivery in 30–60 s.

Keep-alives are off, as by default, so the harness does not exercise the
`keepalive_missed` element of the key. Test 5 of §10 pins it.

"Clean" is the scenario's radio (`delivery_steepness` 1.0). "Lossy" is 0.3, the
channel model's default, with loss on every diagonal hop.

### The chosen rule, on `main` with design 30 (#165)

| radio | rule | before | steady churn | first 10 s | 30 s | reroute | went back |
|---|---|---|---|---|---|---|---|
| clean | today | 0.998 | 42.6 | 0.390 | 0.791 | 7.6 s | 373 |
| clean | **design** (1.5×) | 0.998 | 43.8 | 0.838 | 0.943 | 1.6 s | 0 |
| clean | design at 1.25× | 0.998 | 48.4 | 0.859 | 0.950 | 1.2 s | 0 |
| clean | design at 2× | 0.998 | 42.5 | 0.788 | 0.925 | 2.3 s | 82 |
| lossy | today | 0.791 | 55.3 | 0.278 | 0.590 | 15.6 s | 510 |
| lossy | **design** (1.5×) | 0.795 | 64.3 | 0.630 | 0.738 | 7.6 s | 20 |
| lossy | design at 1.25× | 0.797 | 69.2 | 0.659 | 0.747 | 8.1 s | 15 |
| lossy | design at 2× | 0.795 | 58.1 | 0.578 | 0.722 | 9.9 s | 84 |

Reading "behind" against the most recently heard path instead (mode 406) gives
the same figures as the design in both 1.5× rows. The grid does not produce the
out-of-order case, so §10's test 8 is what separates the two.

### Against the alternatives, on `20b28b01` (before #165)

Here the design's "behind" is read against the most recently heard path (mode
406).

| radio | rule | steady churn | first 10 s | 30 s | reroute | went back |
|---|---|---|---|---|---|---|
| clean | today | 44.5 | 0.384 | 0.791 | 7.7 s | 359 |
| clean | seqno lag > 1 | 44.5 | 0.804 | 0.931 | 2.2 s | 0 |
| clean | seqno lag > 2 | 44.5 | 0.675 | 0.887 | 4.1 s | 78 |
| clean | overdue 2.5×, alone | 44.5 | 0.743 | 0.910 | 3.1 s | 78 |
| clean | overdue 1.5×, alone | 44.8 | 0.844 | 0.944 | 1.6 s | 0 |
| clean | **design** (1.5×) | 44.8 | 0.844 | 0.944 | 1.6 s | 0 |
| lossy | today | 57.2 | 0.285 | 0.591 | 16.0 s | 487 |
| lossy | seqno lag > 1 | 61.3 | 0.648 | 0.745 | 7.6 s | 0 |
| lossy | overdue 1.5×, alone | 65.8 | 0.648 | 0.744 | 7.9 s | 15 |
| lossy | **design** (1.5×) | 65.6 | 0.650 | 0.745 | 8.2 s | 14 |

With a slower OGM schedule (400 ms to 4 s, clean radio, current `main`) the
design takes the first 10 s from 0.302 to 0.858, and reroute from 7.8 s to
1.7 s.

Delivery before the failure does not drop in any row. The price is more
next-hop changes on a lossy mesh (+16% on current `main`): a path that has
missed an OGM now yields to one that has not. That does not reset Trickle or
cost airtime.

## 5. Correctness and edge cases

- **One path.** Nothing is newer than it, so it is never behind, and a ranking
  of one picks it anyway.
- **Everything quiet** (a Trickle interval doubling, an originator gone).
  Paths that all received the last round hold the same number, so none is
  behind, however long the silence. A path that missed that round is behind,
  and ranks below those that received it.
- **Trickle backoff.** The next gap is twice the last, so a path can pass 1.5×
  while on schedule. It is demoted only if another path has already delivered
  a newer number, and recovers when its own copy arrives.
- **A multi-homed originator.** One counter numbers every interface's OGM, so
  a path can be behind for ever (#164's shape). It is not overdue while it
  keeps its own cadence, so it is not demoted.
- **Paths with different cadences** (a LoRa path beside a Wi-Fi one). Each is
  judged by its own interval. A dead slow path is found late later than a
  dead fast one, in proportion.
- **A restarted originator** counts from a low number. A path whose neighbor
  has delivered nothing since still holds the old, higher number. It does not
  compare as behind, so it ranks by TQ as it does today, and it ages out as
  today. A path delivering the new numbers is not late while on schedule. Once
  it passes 1.5× it looks behind the old one and yields to it, even with the
  higher TQ, which today it would not. That lasts at most until its next OGM or
  the old path's age-out. It needs a restart, a path that has stopped, and a
  missed OGM at once, so it is accepted: ruling it out would need the engine to
  remember which paths predate the restart.
- **Wrap.** The comparison is wrapping and signed, as the engine's other
  per-path comparison is. Numbers more than half the space apart have no
  consistent order, but only an overdue path is ever affected.
- **A new path** with no interval estimate uses the seed interval, so it is
  not late early.
- **The cached report.** Lateness depends on time, so `best_next_hop` can lag
  `next_hop` until the originator's next OGM or the next `purge_stale`, as a
  lapsed proof already does. `purge_stale` recomputes every record on each
  tick. No second selection rule is introduced (#117).
- **Loops.** Selection can move to an alternate earlier than today. Design
  29's guards apply unchanged: a re-flood describes the path the node forwards
  on, and `PrevSender` drops a copy that routes back through the receiver, so
  such a path stops being refreshed and becomes late. The measurements above
  do not count loops directly.

## 6. Security

A late verdict needs the victim path to be overdue by the node's own clock, so
**no frame can demote a path heard within 1.5 of its intervals**. This is why the second
condition alone (a seqno lag) is rejected: with it, one injected or replayed
copy with a newer number could demote every honest path at once.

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
  capped at four). The implementation runs `just bench-alloc` and quotes
  `just bench-against main` for the receive and forward benches.
- No new metric. What an operator needs is the next hop in use, which the
  routing table already reports from this same selection.

## 8. Alternatives considered

- **Seqno lag alone.** As good in the sim at lag 1, but wrong off it: a
  multi-homed originator makes live paths lag by up to one less than its
  interface count, which a receiver does not know, and §6's injection problem.
  At lag 2 or more it gives up much of the gain.
- **Overdue alone, at 1.5×.** Measures the same. It would demote a path during
  a quiet spell when no other path has anything newer, in favour of one that
  merely has a longer interval. The second condition costs a few comparisons
  and rules that out.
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

The multiple of the path's interval. **Recommended: 1.5×.** Figures are §4's
first table.

- 1.25× reroutes 0.4 s sooner on the clean radio, and raises steady churn
  there by 14% over today (25% lossy, against 3% and 16% for 1.5×).
- 2× changes steady churn least (none clean, +5% lossy), but leaves returns to
  the dead relay.

Nothing else is left open.

## 10. Implementation

Tests first, in `libs/batman`'s `engine_tests.rs`:

1. A path overdue and behind loses to a live path with a lower TQ.
2. It is still selected when it is the only path.
3. An overdue path that is not behind keeps selection (everything quiet).
4. A behind path that is not overdue keeps selection (the multi-homed case).
5. A keep-alive-missed path ranks below a late one.
6. It wins selection back when its next OGM arrives.
7. The cached `best_next_hop` matches `next_hop` after `purge_stale`.
8. The most recently heard path carries an older number than another eligible
   path: an overdue path holding that same older number is still late.
9. Wrap: a path at `u32::MAX` is behind one at `1`, and not the reverse.
10. A restarted originator: a path holding the old, higher number does not make
    an on-schedule path late, and is not behind it, so TQ decides.

Then in `sim/tests/test_failover.py` (outside the routing lane, so the PR waits
for Ben): raise the flap-back bound from 0.8 to 0.9, as its comment asks, and
update `failover.py`'s prose where it says only age-out detects a dead relay.
`www/sim/data` needs regenerating (#171 already covers that).

Files:

- `libs/batman/src/engine.rs`: `select_path`, `next_hop_unproven_ok`, a shared
  key function, the threshold constant.
- `libs/batman/CLAUDE.md`: step 4 of OGM processing.
- This doc: move to `implemented/`.
