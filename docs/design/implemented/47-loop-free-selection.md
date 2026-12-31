# Design: loop-free next-hop selection, measured, and why not yet

**Status:** Implemented, as decision A (§9): the loops of three or more radios
that #289's echo withdrawal cannot see are accepted as transient and bounded by
the data TTL of 50, and the feasibility condition (§3) is not adopted. Accepted
when #295 merged, under the rule that merging a design PR accepts its
recommendations. Decision A changes no router code; its one deliverable, the
sim's loop-share regression guard (§10), landed in #313 (still fields) and #349
(moving fields). Closes #286. **Revisited in §11 (wf-l00p):** once design 41
ranked paths, loops grew two to eight times, and a cheaper relative of §3 that
does not starve is now in the router. It makes loops rarer, not impossible.

**Scope:** next-hop selection and the OGM re-flood in `BatmanEngine`
(`libs/batman/src/engine.rs`). The recommended option changes no code. The
rejected candidate (§3) adds per-record state and changes selection; it is
specified here so the measurements can be reproduced and the idea is not
re-derived.

## 1. Motivation

#286 (ml-engineer) found relays on a still field picking each other as next
hop for seconds at a time, so a packet sent then circles until its TTL runs
out. #289 removes most two-radio loops: a neighbour's re-flood is stamped with
its next hop (`PrevSender`, TVLV 0x84), and a fresh copy naming us now
withdraws the path we hold through that neighbour.

The stamp names one hop, so it cannot see A → B → C → A. What remains, with
#289 rebased onto `main` at `6dc5285` (the *base* rows of §4):

| field | speed | loop share | loop-seconds | longest | 2 | 3 | 4 | ≥5 |
|---|---|---|---|---|---|---|---|---|
| default | still | 0.011 % | 25.6 | 3.3 s | 8 | 10 | 3 | 0 |
| default | 5 m/s | 0.022 % | 27.2 | 1.9 s | 8 | 13 | 0 | 2 |
| deep | still | 0.100 % | 345.3 | 4.2 s | 76 | 137 | 51 | 17 |
| deep | 5 m/s | 0.107 % | 401.6 | 9.5 s | 73 | 153 | 59 | 33 |

The last four columns count loop episodes by cycle length. Loop share is the
share of reachable pair-samples whose walk (`mobility_sweep.tally`) ends in a
loop. Setup is in §4.

### How a longer loop forms

Each radio re-floods each `(originator, seqno)` once, at the first copy, with
a TQ no better than its selected path's (design 29). A path keeps the TQ of the
last copy it carried until it ages out, six learned intervals later. Selection
compares those TQs with no regard to which seqno each came from.

So at seqno *s*, C goes direct to D and re-floods TQ *x*. B learns "via C,
*x*−10" and selects it. A learns "via B, *x*−20" and selects it. C hears A's
copy, which is stamped `PrevSender = B`, not C, so the echo guard passes it,
and C stores "via A, *x*−30". Later, C's direct path dips below *x*−30, for
example after a run of missed OGMs on a 0.5-delivery link. C selects A, whose
route runs A → B → C. Nobody re-floods *s* again, so the loop holds until a
later seqno re-ranks one of the three. This is the frozen-TQ effect of #166,
closed into a cycle.

## 2. Goals and non-goals

Goals:

- Say whether a sound loop guard exists that fits this engine, and what it
  costs on the fields that showed the loops.
- Leave a decision Ben can take, with numbers.

Non-goals:

- A wire change. Seqno requests (§8) are the known remedy for what §3 costs,
  and they need their own design.
- Dead and frozen paths (#166, design 34), lossy-path ranking (#227, design 41)
  and slot admission (#230, design 43). §5 notes where this work touches
  them.

## 3. The candidate: a feasibility condition

This is Babel's feasibility condition (RFC 8966 §3.5) on BATMAN's state. It is
the standard way to make distance-vector selection loop-free at every instant,
not only after convergence.

**State.** Each `OriginatorRecord` gains a feasibility distance
`fd: Option<(seqno, tq)>`, the seqno and TQ this node last advertised for that
originator. Each `NeighborStats` gains `offered_tq: u8`, the `ogm.tq` its
neighbour sent before our hop penalty and local clamp. It fits in existing
padding.

**Update.** When the re-flood writes a copy of seqno *s* with TQ *T*, set
`fd = (s, T)` and re-run selection. A re-flood happens once per seqno, so the
TQ advertised for a seqno never changes after it is sent. A resync of the
originator's high-water (`SeqnoAdmission::Resynchronised`) clears `fd`, or a
restarted originator's low numbers are never feasible.

**Selection.** `select_path` keeps only feasible paths. A path *p* is feasible
when `fd` is `None`, or *p*'s seqno is newer than `fd`'s, or the two are equal
and `p.offered_tq > fd.tq`.

**Slots.** A copy newer than every held path's seqno, arriving from a fifth
neighbour while all four slots are full, replaces the path holding the oldest
seqno. Without this, that copy advances `fd` past every held path, and the
node starves (§5).

**Why it is loop-free.** Order `(seqno, tq)` pairs by seqno, then by TQ. If X
selects N, then N's advertisement *U_N* is strictly better than `fd(X)`. N
advertised *U_N*, and `fd(N)` is the newest thing N advertised, so `fd(N)` is
at least as good as *U_N*. Around a cycle X → N → … → X this gives
`fd(X) < fd(X)`, which is impossible. While X stays on N, `fd(X)` moves only
when X re-floods, and then X's selected path must be feasible against the new
value or X moves off it. Nothing in the argument depends on cycle length,
timing or on frames arriving.

Two events reset `fd` and fall outside that argument: the resync above, and an
originator record evicted at capacity and later re-learned with no `fd`. Both
make the node accept any path for that originator once, exactly as on `main`,
so in that window it can join a loop; the guarantee holds again from its next
re-flood.

## 4. Measurements

Setup: `sim/scenarios/mobility_sweep.py` (#284) fields `default` and `deep`,
seeds 0–29, still (`draw_at_speed(seed, 0.0)`, the static twin) and at 5 m/s.
Every radio uses Trickle 200–2000 ms. Pairs are judged every 100 ms from 20 s
to 120 s with the sweep's own walk. `wayfinder_py` was reinstalled for each
build. The prototype is on branch `agent/routing/feasibility-prototype`
(`0912e043`): #289 rebased onto `6dc5285`, the condition behind compile-time
switches, and the scripts in `sim/scenarios/feasibility/`. *Base* is #289
alone.

Shares of reachable pair-samples, **pooled**: every pair-sample of the 30
seeds counts once, so a large field weighs more than a small one (seed 0's
deep field has 306 ordered pairs, seed 2's has 42). *no route + dead end* is a
walk that stops at a radio with no next hop. The rows do not sum to 1: the
remainder is `weak_link` and `gone_link`, a walk that reaches a hop the sweep
judges too lossy or out of range (37 % of base deep still, 8 % of base default
still). *changes* is next-hop changes summed over the 30 runs.

Each build is the prototype compiled with the switches named here
(`option_env!`, so set at `cargo build` time, then `uv sync
--reinstall-package wayfinder-py`):

| build | switches |
|---|---|
| base | `WF_NO_FEAS` |
| strict, 4 slots | none |
| strict + displacement | `WF_DISPLACE` |
| §3 | `WF_OFFERED` + `WF_DISPLACE` |
| fallback | `WF_FALLBACK` (strict, 4 slots) |
| displacement only | `WF_NO_FEAS` + `WF_DISPLACE` |

| build | field | speed | working | loop | no route + dead end | changes |
|---|---|---|---|---|---|---|
| base | default | still | 0.9194 | 0.00011 | 0.0000 | 101,198 |
| base | default | 5 m/s | 0.9434 | 0.00022 | 0.0000 | 95,537 |
| base | deep | still | 0.6267 | 0.00100 | 0.0005 | 127,680 |
| base | deep | 5 m/s | 0.6903 | 0.00107 | 0.0004 | 116,586 |
| strict, 4 slots | default | still | 0.8864 | 0 | 0.0591 | 249,530 |
| strict, 4 slots | deep | still | 0.5604 | 0 | 0.2093 | 357,417 |
| strict + displacement | default | still | 0.9074 | 0 | 0.0056 | 230,292 |
| strict + displacement | deep | still | 0.5807 | 0 | 0.0533 | 383,992 |
| **§3** (offered TQ + displacement) | default | still | 0.9073 | **0** | 0.0030 | 226,381 |
| **§3** | default | 5 m/s | 0.9480 | **0** | 0.0017 | 206,865 |
| **§3** | deep | still | 0.5816 | **0** | 0.0437 | 368,553 |
| **§3** | deep | 5 m/s | 0.7058 | **0** | 0.0237 | 344,652 |
| fallback (§8) | deep | still | 0.6247 | 0.00275 | 0.0004 | 242,116 |
| displacement only | deep | still | 0.5899 | 0.01555 | 0.0008 | 298,020 |

*Strict* is the condition without `offered_tq`. At an equal seqno it admits
*p* when `p.last_tq > 0 && p.last_tq >= fd.tq`, where `last_tq` is
`min(offered − 10, local)`, our post-penalty, post-clamp TQ
(`engine.rs`, the `computed_tq` lines of the OGM arm). That is still sound,
because the hop penalty is a fixed 10 with `saturating_sub`: a `last_tq` above
zero means `offered ≥ last_tq + 10 > last_tq ≥ fd.tq`, so `offered > fd.tq`
and §3's argument applies unchanged. The `> 0` term is what excludes the
saturated case, where `offered` could be below 10 and so not above `fd.tq`.
The bound leans on the penalty being a constant of at least 1; a configurable
or zero penalty would need `offered_tq`. It is stricter than §3 by at least the
penalty, which is why it starves more.

Paired by seed, §3 against base, change in working share. This is the **mean
of per-seed shares**, each seed weighing the same, with the standard error
over 30 seeds:

| field | still | 5 m/s |
|---|---|---|
| default | −0.0079 ± 0.0035 (worse in 13/30) | +0.0030 ± 0.0025 |
| deep | **−0.0412 ± 0.0045 (worse in 28/30)** | +0.0016 ± 0.0063 |

The two tables use different averages, and they differ most where a few
large fields dominate the pool: subtracting rows of the pooled table gives
−4.51 points on deep still (paired −4.12), −1.21 on default still (−0.79) and
+1.55 on deep at 5 m/s (+0.16 ± 0.63). The per-seed figure is the one that
asks "is this seed's mesh better or worse", so the headline numbers below are
per-seed.

Read together:

- §3 removes every loop, as §3's argument says it must.
- To remove a 0.10 % loop share on the deep still field, it gives up 4.1 points
  of working share (per-seed mean; 4.5 pooled), nearly all of it to radios with no feasible next hop. On a
  moving field it is a wash.
- Next-hop changes go up 2.2–3×.
- Displacing the oldest-seqno slot without the condition raises loops about
  15× on the deep still field. Design 43 displaces by rank, not by seqno, and
  never the selected path, so this does not measure it. It does say a slot
  rule can create loops, and design 43's measurements should count them.

## 5. Why it starves

Two causes, found by dumping records at *no route* samples (`default` seed 0,
strict build):

1. **The four-slot table** (#230). The first copy of seqno *s* came from a
   neighbour with no slot. It was re-flooded, which moved `fd` to *s*, but no
   held path carried *s*, so none was feasible until one delivered *s*+1. For
   example, at 30.0 s, n1 → n3 had high-water 23 and paths at seqnos 21, 20, 22
   and 17. Displacement fixes most of this: deep still, 20.9 % → 5.3 %.
2. **No way to ask for a newer seqno.** After `fd = (s, T)`, a path that
   carried *s* at an offered TQ of *T* or less is infeasible. If the path we
   selected is then withdrawn, aged out or filtered (an echo, a lapsed proof
   or keep-alive, design 30's symmetry check), we have no route until the
   originator's next OGM reaches us. A radio with no route does not re-flood,
   so its own neighbours fall behind as well (the *dead end* share). Babel
   handles this with a seqno request: the starving node asks the originator to
   number a fresh update. This engine has no such message.
3. **Multi-homed originators** (not measured, since every sim radio here has
   one interface). An originator numbers each interface's OGM from one counter
   (#164), so a path that hears only one of its interfaces always lags the
   newest seqno by up to the interface count minus one. Under §3 that path is
   infeasible from the moment another interface's OGM moves `fd` past it until
   it carries a newer number, which is most of every round, however good the
   path is. Design 34 §8 rejects seqno lag as a ranking signal for the same
   reason.

Four of the five `batman` unit tests that fail on the prototype are case 2 (the
fifth is the footprint bound, §7): a
degraded selected path (keep-alive missed, proof lapsed, pruned) should hand
over at once to a live alternative at the same seqno, and under §3 that
alternative is infeasible.

## 6. Security

§3 adds no capability an attacker lacks today, but it extends one. `tq` is not
signed. A neighbour with a good link that delivers the first copy of a seqno
with an inflated TQ is selected today. Under §3 it also raises `fd` for that
seqno, so honest paths stay infeasible after it stops, until the next seqno
arrives. That is a route denial lasting one OGM interval, the class design 09
§8.11 was careful not to tie to who delivers first. It is one more reason not
to adopt §3 without §8's request mechanism.

## 7. Mixed versions, footprint, observability

- **Wire:** none. Each node decides for itself, and an upgraded node is
  loop-free among upgraded neighbours. A cycle that passes through an old node
  is not covered, since that node never checks feasibility.
- **Footprint:** `fd` is 8 bytes per originator record, 256 B on a
  32-originator board engine. That is enough to fail
  `capacity_tests::a_board_profile_engine_fits_a_board` as it stands, which
  is #72/#75 territory. `offered_tq` costs nothing (padding).
- **Observability**, if ever built: a counter of selections refused as
  infeasible, and a gauge of originators with paths but none feasible. The
  second is the starvation in §5, and it is what an operator would need to
  see.

## 8. Alternatives considered

- **Fall back to the best infeasible path when nothing is feasible.** Measured
  (*fallback* row): loops rise above base (deep still 0.275 % against 0.100 %),
  because starvation happens exactly where loops would form. Rejected.
- **Feasibility plus seqno requests (Babel in full).** This is the sound fix
  without the starvation. It needs a new control message: a request that
  travels toward the originator, and an originator answering early. That is a
  wire change with its own airtime, rate-limiting and authentication questions
  on a duty-cycled radio, so it is a separate design. Worth writing only if
  loops prove costly under traffic (§9).
- **A longer `PrevSender`: a stamp of the last *k* hops.** Each relay appends
  its next hop's own stamp, so a fresh copy naming us anywhere in the list
  withdraws the path, as #289 does for *k* = 1. With *k* = 3 it would see
  cycles of up to four radios, which in base are 264 of 281 episodes on the
  deep still field. This is a wire change (TVLV 0x84 grows by 6 bytes per hop,
  against BLE's 270-byte cap, #233). It also needs 6·(*k*−1) bytes per path to
  hold the neighbour's stamp, and like #289 it acts only when a fresh stamped
  copy arrives, so it narrows the window rather than closing it. Not
  recommended: more state, a wire change, and no guarantee.
- **Rank by seqno freshness first.** This is §3's seqno half without the TQ
  half. It does not prevent loops at equal seqnos, it carries the same churn,
  and design 34 §8 declines seqno lag for #166 because of multi-homed
  originators (§5, case 3).

## 9. Decision for Ben

**Decided: A** (accepted with #295's merge). Accept the remaining loops as
transient and TTL-bounded, and close #286 once #289 merges. #289 merged, and
#286 closes with this record. C's trigger stands: revisit with seqno requests
if a traffic measurement shows loops costing more than the walk share
suggests, and before a duty-cycled LoRa deployment of more than a few relays.

- **A. Accept** (recommended). After #289, loops are 0.01–0.02 % of reachable
  pair-samples on the default fields and 0.10 % on the deep ones, mostly three
  and four radios, the longest 9.5 s. The mobility sweep's still-field loop
  share is the regression number, and a sim test pins it (§10).

  **What a looped packet costs.** Unicast, multicast copies and echo probes
  leave with TTL 50 (`libs/wayfinder/src/lib.rs`: `handle_local`,
  `handle_local_mcast`, the ping emitter), and a relay
  drops at `ttl <= 1` and otherwise forwards at `ttl − 1`
  (`libs/batman/src/engine.rs`, the unicast arm). A packet caught in a loop is
  therefore sent 50 times before it is dropped, and never delivered. A
  delivered one is sent *h* times for an *h*-hop path. The walk does not record
  *h*; taking *h* = 3 as typical of these fields, if traffic were spread over
  pairs as the walk's samples are, loops add 0.001 × 50 / 3 ≈ **1.7 % airtime
  on the deep fields** and 0.0002 × 50 / 3 ≈ 0.3 % on the default ones, on top
  of losing those packets.

  The average hides the shape, which is the uncomfortable part. The cost lands
  on the two to four radios in the cycle, in a burst: in a three-radio loop
  each one relays about 16 copies of every packet that enters it, for as long
  as the loop holds (up to 9.5 s). On a duty-cycled radio that is a real
  budget: a LoRa frame of ~200 ms airtime looped 50 times is 10 s on air,
  about 3.3 s per radio, which at a 1 % duty cycle is over five minutes of
  each radio's allowance, from one packet. Under a steady flow, every packet
  sent while the loop holds pays it. On the sim's fields (no duty cycle, no
  flows) this does not show, which is why C's trigger below is a traffic
  measurement and not the walk.
- **B. Adopt §3 now.** Loop-free by construction, but −4.1 points of working
  share on the deep still field (worse in 28 of 30 seeds), 2–3× next-hop
  churn, 8 bytes per record, and a one-interval route denial for a TQ forger.
- **C. Design seqno requests, then adopt §3 with them.** The sound fix. It
  costs a wire change, and nothing here shows the loops cost more than what
  it would take on the meshes measured. Revisit if a traffic measurement
  (delivery and airtime with flows running, not the walk) shows loops costing
  more than the 0.1 % walk share suggests, and before a duty-cycled LoRa
  deployment of more than a few relays, where A's per-packet burst is the
  worst case.

## 10. Implementation

Under A, the router does not change. The one deliverable is a regression
guard in the sim, which is the ml-engineer's lane: a test that runs
`mobility_sweep`'s static twins (default and deep, a few seeds) and asserts the
loop share stays at or below its value with #289. It is #294, and
landed as `sim/tests/test_mobility_sweep.py`'s
`test_a_still_field_loops_no_more_than_it_did_with_289` (#313), with a
moving-field ceiling added in #349.

Under B, §3 gives the tests. In `libs/batman/src/engine_tests.rs`:

1. The issue's A → B → C → A cycle as a unit test. C does not select A's path
   at the same seqno, and does at a newer one.
2. `fd` is cleared on resync, and a restarted originator's numbers are
   feasible.
3. A newer copy from a fifth neighbour displaces the oldest-seqno slot.

Then a `wayfinder-test` scenario with a three-radio ring that loops on `main`.
The four unit tests §5 describes change meaning and must be rewritten, not just
updated. Files: `libs/batman/src/engine.rs` (`select_path`, the re-flood
block, path learning), `libs/batman/src/lib.rs` (`OriginatorRecord`,
`NeighborStats`), `libs/wayfinder-py/src/state.rs` (destructuring).

## 11. Revisited: hold to the route you advertised (wf-l00p)

Decision A rested on loops of 0.01–0.02 % on default fields and 0.10 % on deep
ones. Design 41 ranks a path by its echo ratio, which steps with every OGM of
ours, so nodes change next hop more often, and loops grew to 0.07 % and
0.34–0.54 %.

### What the loops are

Traced on the sweep's fields with every node's table recorded each 100 ms:

- **Moves nobody hears about.** In 77–87 % of the time spent in loops, every
  node of the cycle ranks paths of the same seqno. Each re-flooded it through
  one next hop, then heard other copies of the same number that rank higher
  and moved, and a node re-floods a seqno only once. When two to four
  neighbours do so in one round they can close a circle, which stands until
  the next round.
- **Ties at zero.** In about 57 % of loop time on deep fields a TQ in the
  cycle is at or near zero. The hop penalty has used up the scale, all paths
  tie, and a tie went to whichever path sat last in the table.

### The rule

1. When a re-flood of the originator's newest seqno leaves, the node records
   the TQ it carried (`OriginatorRecord::advertised_tq`, by
   `BatmanEngine::note_reflooded`). Until it re-floods a newer seqno, it moves off
   its next hop only to a path that carries the same seqno and whose neighbour
   offered *more* than that TQ. An offer built on our copy of this seqno is
   always lower, so such a neighbour is not repeating our own route back to
   us. (One still on an older seqno's path can be; see below.)
2. A tie keeps the next hop in use.

**What differs from §3 is the way out.** §3 filters every path, the next hop in
use included, so a newer seqno from anywhere can leave a node with no feasible
path and no route. Here the next hop in use is always allowed, and if it stops
being usable (stale, unproven, keep-alives missed, or late by design 34) the
bound is dropped and the best remaining path wins, as before. So a node never
loses a route to this rule. The price is that loops stay possible: through
that fallback, and through a node that keeps a next hop carrying an older
seqno. §8's *fallback* row raised loops because it fell back whenever the
condition starved a node, about once a round. This one falls back only when
the next hop itself fails.

### Measurements

Share of reachable pairs in a loop, `mobility_sweep.run_field`. Seeds 0–39 are
the ones the rule was chosen on; 40–79 were run once, afterwards.

| field | 0–39 before | 0–39 after | 40–79 before | 40–79 after |
|---|---|---|---|---|
| default, still | 0.076 % | 0.020 % | 0.056 % | **0.009 %** |
| default, 20 m/s | 0.069 % | 0.027 % | 0.036 % | **0.018 %** |
| deep, still | 0.543 % | 0.218 % | 0.343 % | **0.156 %** |
| deep, 20 m/s | 0.344 % | 0.229 % | 0.336 % | **0.243 %** |

Working routes on seeds 40–79 go from 71.3 % to 72.6 % on still deep fields,
from 54.7 % to 55.4 % on moving ones, and are level on default ones.

Packets delivered, change in points, paired by field, with a 95 % bootstrap
interval:

| | fields | change |
|---|---|---|
| **Wi-Fi with retries** (design 56) | | |
| still deep fields, seeds 0–59 | 60 | +0.3 (−0.1 to +0.9) |
| still deep fields, seeds 60–119 | 60 | **+1.0** (+0.4 to +1.5) |
| default fields | 60 | +0.1 (−0.0 to +0.2) |
| 12-node grid | 200 | +0.0 (−0.3 to +0.4) |
| a relay dies: before / after | 98 | −0.2 (−0.5 to +0.1) / −0.6 (−1.7 to +0.5) |
| **No contention, no retries** | | |
| reroute sweep: before / after the failure | 197 | +0.3 (−0.6 to +1.1) / +1.1 (+0.0 to +2.3) |
| deep fields, still / 20 m/s | 60 | **+0.8** (+0.2 to +1.4) / **+1.1** (+0.3 to +1.9) |
| lasting fades | 60 | **+0.4** (+0.1 to +0.7) |
| **Slow LoRa** (`crowded_lora.py`) | | |
| 60 s, 4 / 8 / 14 sensors | 30 | +0.6 (−0.5 to +1.8) / −0.6 (−1.3 to −0.0) / −0.2 (−0.5 to +0.2) |
| 300 s, 4 / 8 / 14 sensors | 30 | −0.1 (−0.3 to +0.0) / −0.2 (−0.5 to +0.2) / −0.2 (−0.9 to +0.6) |

The one interval below zero, eight sensors on an overloaded LoRa channel, is
one of seventeen, and only just.

Time to heal after a dead relay, on the reroute sweep's fields with the same
flow and up to 60 s counted:

| keep-alive | fields | median before → after | paired change in the mean |
|---|---|---|---|
| none | 0–199 | 4.7 → 4.8 s | −0.5 s (−2.7 to +1.5) |
| 1 s | 0–199 | 3.4 → 3.2 s | +0.2 s (−1.1 to +1.6) |
| 250 ms | 0–399 | 2.6 → 2.2 s | −0.3 s (−1.7 to +1.2) |

### In the sim's tests

- Three of the four loop ceilings come down (still default 0.15 % to 0.04 %,
  still deep 0.35 % to 0.18 %, moving default 0.20 % to 0.06 %). **The fourth
  goes up**, moving deep from 0.25 % to 0.35 %: on its six seeds loops go from
  0.214 % to 0.253 %, while they fall by a third on forty seeds and by a
  quarter on forty fresh ones.
- `test_keepalives_heal_faster_on_the_same_fields` compared the medians of
  about five measured fields, and failed. That is noise: over eight windows of
  12–13 seeds in 0–99, keep-alives lose on three with this rule (0–11, 12–23,
  37–49) and on two without it (37–49, 62–73), and over all of 0–99 the medians
  are 3.6 s against 2.6 s with it and 3.8 s against 2.6 s without. The test now
  pools seeds 0–49, and also asserts that keep-alives heal faster on more of
  them than slower (16 against 11; 16 against 8 without the rule).
- The sandbox's *kill a relay* demo moves from seed 5 to 8, where the stream
  crosses the relay it kills.

### Tried and not taken

Loop share on seeds 0–39: default still / 20 m/s, deep still / 20 m/s, in %.

| | loops |
|---|---|
| before | 0.076 / 0.069 / 0.543 / 0.344 |
| the rule, both halves | 0.020 / 0.027 / 0.218 / 0.229 |
| half 1 alone | 0.014 / 0.024 / 0.271 / 0.246 |
| half 2 alone | 0.077 / 0.071 / 0.426 / 0.297 |
| hysteresis of 10 TQ | 0.074 / 0.052 / 0.355 / 0.329 |
| hysteresis of 30 TQ (fewer working routes) | 0.022 / 0.036 / 0.508 / 0.482 |
| a rival must carry a newer seqno unless 10 TQ better | 0.075 / 0.060 / 0.609 / 0.437 |
| echo ratio read once a round | 0.099 / 0.069 / 0.589 / 0.419 |

A hop penalty that shrinks with a low TQ, on top of the rule, keeps deep paths
apart instead of tying them at zero. It adds another 0.8 points of working
routes on still deep fields but loops more there (0.319 %), so it is filed as
wf-z3r0 and not mixed in here. Releasing the bound as soon as a node has fallen
back changed no healing time measurably and was left out as well.

**Known side effect (wf-dt0k).** Where two relays tie, or nearly do, half 2
makes a flow switch between them in many rounds. The first copy of a new number is
compared with the other relay's copy of the last one, and the tie that follows
keeps whichever won. On the grid where it was measured it cost no
delivery and made no clear difference to packet order. Asking a path with another number to be more
than 10 TQ better nearly stops it. On still deep fields that rule delivered
0.94 points less over seeds 0-99 (95 %: 0.50 to 1.38 less). Over seeds 100-159
the loss was 0.34 points and not clear (0.89 less to 0.19 more). A rule that may
lose packets, against a switch that was not seen to lose any, was not taken.

### Security, versions and cost

- **Security.** §6's concern is that a forged TQ raises the bound and denies
  honest paths until the next seqno. Here a node that follows a forger keeps
  following it for the rest of the round, where before it could leave at the
  next better copy. It is not left without a route, and a next hop that goes
  silent releases the bound at once. The bound is our own advertisement, which
  only the path we already chose sets.
- **Wire and mixed versions.** Nothing changes on the wire. Each node decides
  for itself.
- **Cost.** Two bytes per originator record, before padding. The WL55 relay's deepest stack
  chain stays at 58 % of its stack.
- **Observability.** None added: a held route shows as the reported next hop,
  as every selection does.
