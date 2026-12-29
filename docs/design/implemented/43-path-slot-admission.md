# Design: keep the best four paths, not the first four

**Status:** Implemented, as §9's option A (accepted in wf-208, 2026-12-20).
Fixes #230. §11 says where the code departs from §3 and has the measurements on
the shipped code.

**Scope:** path admission in `BatmanEngine::handle_ogm`
(`libs/batman/src/engine.rs`). No wire change, no new per-path or
per-neighbour state, and no change to how a path ranks (designs 34 and 41),
when it ages out, its TQ, the proof and link-symmetry filters, or the
originator table's own eviction. The table stays four paths: its size is
#72's and #75's question.

## 1. Motivation

An `OriginatorRecord` holds at most four paths (`paths: HVec<NeighborStats,
4>`). `handle_ogm` refreshes a path it already holds, pushes a new one while
`paths.len() < 4`, and otherwise drops the OGM's path on the floor. Nothing
reconsiders the four. The first four neighbours heard keep their slots until
one of them ages out, which is six of its *own* learned intervals. A slow,
rarely-heard path learns the longest interval, so it holds its slot longest.

So selection, which picks the best of the paths held, can only be as good as
the four that happened to arrive first. Every ranking change (design 34's
lateness, design 41's reception ratio) works under that ceiling.

**How often the table is full.** In the reroute sweep
(`sim/scenarios/reroute_sweep.py`, adverts only, 197 seeds of 0–199 with a
flow, 6 to 24 nodes a field, 15.9 on average) the four slots are full almost
all the time. A run's nodes together received about 122,000 OGM copies from a
fifth neighbour of an originator whose record was full. In 61% of those, the
refused path's TQ was higher than that of the held path §3 would pick as
the victim (the weakest one not selected). In 0.7% a held path had already aged out and was only waiting for
`purge_stale`.

**Where it bit** (#230). Seed 7, n7 streams to n8. With design 41's prototype,
n7's slots fill by 5 s with paths via n8 (direct, noiseless delivery
0.52–0.87), n14, n15 and n10. The clean two-hop path via n12 (0.99, then 1.0)
is never admitted, although n12 holds n8 at TQ 176–233 and re-floods it every
round. n7 sends direct, and every packet lost in 30–40 s is lost on that link.
On `main` the race happens to go the other way. The same seed on the measured
34+41 build below goes direct without this design and via n12 with it.

## 2. Goals and non-goals

Goals:

- A full table admits a path that selection would rank above one of the paths
  it holds, in that path's slot.
- **The selected path is never displaced.** Admission alone cannot move
  forwarding off the path in use. Only selection does that, by its own key.
- A table with a free slot behaves as it does today.
- The rule ranks by selection's own key, so it composes with designs 34 and 41
  without a second ranking to keep in step.

Non-goals:

- A bigger table. Four paths is a footprint question (#72, #75).
- Changing how a path ranks. A lossy direct link that outranks a clean
  relayed one is #227's, and design 41's.
- The originator table's eviction (`MAX_ORIGINATORS`), which is a separate
  least-recently-heard rule.

## 3. Design

When an OGM for originator `o` arrives from neighbour `n`, and is not a stale
copy for that path (unchanged), and `o`'s record holds four paths, none via
`n`:

1. **Pick the victim.** Among the held paths, excluding the one
   `record.best_next_hop` names, take the minimum of

   ```
   (!stale(p), eligible(p), rank(p), Reverse(now - p.last_heard))
   ```

   - `stale(p)` is `path_stale`, the age-out test `purge_stale` applies. A path
     that has aged out but not yet been swept goes first.
   - `eligible(p)` is what `select_path` filters on: `proof_current` and
     `hears_us` for `p`'s neighbour. A path selection cannot use goes before
     one it can.
   - `rank(p)` is selection's key with the eligibility filters taken out:
     `effective_tq(p)` today, `(!keepalive_missed, !late, effective_tq)` with
     design 34, and with design 41's ratio inside `effective_tq`. It is the
     same function `select_path` maximises, called on the same path.
   - Ties go to the path heard longest ago.

2. **Rank the newcomer** with the same function, on the path it would be:
   `NeighborStats { neighbor_ident: n, last_tq: computed_tq, last_heard: now,
   last_seqno: incoming_seqno, interval_estimate_ms: 0 }`. It is never late
   (it was just heard), and `effective_tq` applies `n`'s keep-alive state and
   design 41's ratio for `n`, which are per neighbour and already known.

3. **Admit** `n` in the victim's slot, overwriting it with the path above, if
   the victim is stale, or if

   ```
   (eligible(n), rank(n)) > (eligible(victim), rank(victim))
   ```

   strictly. Otherwise drop it, as today.

4. Then `refresh_selection` runs, as it does after every OGM. Because the
   selected path is never the victim, the result is either the path selected
   before (unless its own state changed, as on any OGM) or the newcomer, if it
   outranks it. The second is what selection
   would do today if the newcomer had found a free slot.

The comparison puts eligibility first. An unproven or unverified newcomer can
take only a slot that selection cannot use either. It cannot push out a usable
backup that it may never replace, and an outsider cannot use the rule to empty
a table of usable paths (§6).

**What a displaced path loses** is its `NeighborStats`: the last TQ and seqno,
and the learned interval. If it is heard again it re-enters as a newcomer, with
the seed interval, like any new path. Nothing else is per path: design 41's
reception evidence and design 30's link symmetry are per neighbour, and the
proof table is per neighbour, so a path that comes back keeps its standing.

No hysteresis margin. A displacement does not change the next hop, so the
churn a margin would damp is in the backup slots only, and §4 measured a
margin of 16 as no better.

## 4. Measurements

Prototype at `agent/routing/path-slot-measure`, on `main` at `663cdbab`.
Modes 0–3 ran at `314da7b6`, mode 4 at `c94c483b`, which adds only mode 4 and
the least-recently-heard tie-break. `PROTO43` selects the rule at run time:

| mode | rule on a full table |
|---|---|
| 0 | `main`: drop the newcomer |
| 1 | take a stale slot only |
| 2 | take a stale slot, else displace the weakest unselected path if the newcomer's TQ is strictly higher |
| 3 | as 2, with a lead of more than 16 |
| 4 | **this design**: §3 as written, with `rank = effective_tq` |

Modes 0, 2 and 3 were also run on design 41's measurement build with design
34's selection on top (`agent/routing/path-slot-measure-3441`, `e067a28d`, on
`agent/routing/design41-measure-34`, `PROTO166=1006`). That is the order the
routing log plans: 34, then 41. The victim there ranks by 41's `effective_tq`
but not by 34's lateness bit, so it is a slightly weaker form of §3.

Reroute sweep, adverts only, 197 seeds of 0–199. Every run streams the pair
mode 0 on `main` picked, so all rows are paired. "Before" is delivery over the
10 s before the relay dies, "after" from the failure to the end of the run
(60 s), "held" the runs whose reroute delivered at least 0.9 to the end,
"median restore" the median time to sustained delivery over runs that
recovered. Intervals are a 95% paired bootstrap over seeds.

| build | rule | before | after | Δ after vs same build, mode 0 | held | median restore |
|---|---|---|---|---|---|---|
| `main` | 0 | 0.837 | 0.617 | | 31 | 11.6 s |
| `main` | 1, stale only | 0.837 | 0.621 | +0.005 [−0.011, +0.020] | 32 | |
| `main` | 2 | 0.842 | 0.664 | +0.048 [+0.029, +0.066] | 45 | 11.6 s |
| `main` | 3, margin 16 | 0.842 | 0.659 | +0.042 [+0.024, +0.060] | 45 | 11.0 s |
| `main` | **4, this design** | 0.843 | 0.660 | **+0.044 [+0.025, +0.063]** | 44 | 11.0 s |
| 34+41 | 0 | 0.845 | 0.689 | | 30 | 7.0 s |
| 34+41 | 2 | 0.844 | 0.738 | +0.049 [+0.032, +0.065] | 53 | 4.8 s |
| 34+41 | 3, margin 16 | 0.845 | 0.734 | +0.045 [+0.029, +0.061] | 49 | 5.6 s |

What this shows:

- **The gain is after the failure, and it adds to designs 34 and 41.** When a
  relay dies, a node can only move to a path it holds. With the best four held,
  more runs have a good one to move to: after-failure delivery rises by about
  0.045 under either ranking, and on the 34+41 build the median restore falls
  from 7.0 s to 4.8 s and held reroutes rise from 30 to 53. Against `main`,
  34+41 with displacement is +0.121 [+0.103, +0.139] after the failure, where
  34+41 alone is +0.072.
- **Before the failure nothing moves** (every Δ before is within ±0.006, all
  intervals straddle zero). That is what the design predicts. Before the
  failure the losses are on marginal links that selection *chooses* (1,023 of
  1,610 lost packets on `main`), which is a ranking problem (#227). Admitting
  more paths does not help a ranking that prefers the wrong one.
- **Reclaiming stale slots alone does nothing** (mode 1). The paths that block
  admission are live ones.
- **A margin does not help** (mode 3, on both builds), and **eligibility first
  costs nothing** (mode 4 against mode 2, within noise). Mode 4 is proposed
  for §6's reason, not for a measured gain.
- **Loops before the failure** are few and on few seeds (89 packets on 5
  seeds on `main`, 42 on 9 in mode 4, 6 on 2 or 3 on the 34+41 build), so they
  are noise here rather than an effect.

**Cost in slot churn.** In mode 2 a run admits about 14,300 displaced paths
across all its nodes' records, about 0.6 per record per second over a 100 s
run. These are swaps in the backup slots as TQ jitter reorders the weakest
paths, and each costs a struct write and a selection refresh that already runs
on every OGM. They never change the next hop by themselves (§3, step 4).

## 5. Correctness and edge cases

- **Forwarding cannot be moved by admission.** The selected path is excluded
  from the victims, and the newcomer is selected only if it outranks the
  selected path, which selection would do anyway with a free slot.
- **No path is admitted that selection would not prefer.** The comparison is
  selection's own key, so the four held are, after each OGM, never worse than
  before it by that key, with eligible paths ahead of ineligible ones.
- **A route is never lost by admission.** A displacement replaces one path
  with another. `refresh_selection`'s "route lost" signal (design 33) cannot
  fire from it.
- **Ping-pong.** Two neighbours of similar rank can trade the fourth slot on
  alternate OGMs. Each trade costs the loser its learned interval and nothing
  else. The selected path is unaffected (above). Measured in §4.
- **A neighbour's own direct path.** A record for a direct neighbour can
  today be filled by four relayed paths before its direct OGM arrives, which
  locks the direct path out. The direct path usually has the highest TQ, so
  it now displaces the weakest relay.
- **Authenticated mesh, a new neighbour.** It is unproven until its challenge
  completes, so it can take only stale or ineligible slots. That does not
  starve it in the usual case: challenges go to every neighbour on any held
  path (`next_challenge_after`), and a new neighbour normally holds the direct
  path in its own record, which its own OGM reaches first. Once proven, it
  competes on rank. If that record is already full of four proven relayed
  paths and the neighbour is on no other held path, it is never challenged and
  stays out. That is today's behaviour for every full record, so this design
  does not make it worse, and it is the one case eligibility-first does not
  fix.
- **Old copies** displace nothing: only a current OGM does (§11). As accepted,
  this said they were dropped before admission, which is true only for a
  neighbour that already holds a path.
- **Selection key changes later.** `rank` is the function `select_path`
  maximises, not a copy of it. An implementation that factors the two into
  one key function keeps them in step (§10).

## 6. Security

Today a sender that fills four slots first keeps them for as long as it keeps
sending, so on an open mesh an outsider with four MACs can lock legitimate
paths to an originator out of a record. That gets better, not worse: a
squatter now has to outrank the paths it holds back.

What an outsider gains: on an open mesh, a strong-signal sender advertising a
high TQ (clamped by `local_quality`, as today) can displace the three backup
paths, one at a time, but never the selected one. That leaves a node with
fewer good backups when its relay dies. With a free slot today it could
already be admitted and, by outranking, be selected, which is the larger
harm, and is #227's and design 41's to limit.

On an authenticated mesh, eligibility comes first. An unproven sender, which
is every outsider, can take only a slot that is stale or holds an unproven
neighbour. It cannot displace a proven path.

No new parsing, no new state, and nothing a remote frame can make panic.

## 7. Mixed versions, footprint, observability

- **Nothing changes on air.** Each node manages its own table, so old and new
  nodes mix freely.
- **No RAM.** The rule reads state already held. `CentralRouter`'s size is
  unchanged on every board. The implementation measures flash on the WL55
  (`just build-wl55jc`) and runs `just stack-budget`, because it adds a scan of
  at most four paths to `handle_ogm`.
- **Hot path.** The scan runs only when the table is full and the sender is
  not already held. The implementation runs `just bench-alloc` and quotes
  `just bench-against main` for the receive benches.
- **One counter.** `BatmanEngine::path_displacements`, a saturating `u32` of
  admissions that displaced a path, with a `CentralRouter` accessor. A
  sustained rate says that this node hears more than four routes to its
  originators. That is what would justify a larger table on a board (#72), and
  an operator cannot see it otherwise. Its wire-to-TUI half is filed when the
  implementation lands, per the routing lane. A count of *refused*
  admissions is not proposed: it counts every OGM copy from a fifth
  neighbour, about 120,000 per run in §4, and says nothing displacements do
  not.

## 8. Alternatives considered

- **Reclaim stale slots only** (mode 1). Fixes nothing measurable: the
  blockers are live paths.
- **Evict by age, the least recently heard.** That is the slowest path, which
  is the one most likely to hold a slot today. But it would evict a slow clean
  path in favour of a fast lossy one, which is the wrong way round, and its
  "age" is relative to an interval each path learns for itself.
- **A hysteresis margin** (mode 3). No gain, measured on both builds.
  Displacement does not move forwarding, so there is nothing for it to damp.
- **TQ only, without eligibility first** (mode 2). Measures the same, but lets
  an unproven sender push out a proven backup.
- **More slots.** Five or eight paths cost RAM on every record, on boards
  where #72 and #75 are already short of it. Admitting the best four helps
  every board for nothing.
- **Displace the selected path too**, when the newcomer outranks it. The
  newcomer would then be selected anyway, so excluding the selected path
  changes only which *backup* leaves, and keeping the old best as a backup is
  the useful choice: it was the best path a moment ago.

## 9. Decision for Ben

**Accept §3 as the admission rule, landing after design 34's implementation.**

Options:

- **A. This design** (recommended). +0.044 after-failure delivery on `main`,
  +0.049 under 34+41, no RAM.
- **B. Stale reclaim only.** Smallest change, no measured effect.
- **C. Leave it.** Designs 34 and 41 still help (+0.072 together), and keep
  the ceiling #230 describes.

### Where it goes in the order

The principal asked (#230) where this goes against designs 34 and 41. It
goes **after design 34**, and is independent of design 41:

- It is not a defect against a stated spec. `OriginatorRecord::paths` says
  "up to four alternate paths", and nothing says which four, so it needs this
  design and Ben's acceptance like the other two.
- §4 shows its gain is additive to 34+41 and of the same size without them, so
  nothing waits for it, and it waits for nothing in them.
- Its victim ranking calls selection's key. Landing it after design 34 means
  implementing §3 once against the key design 34 introduces, rather than
  against today's and then again.

## 10. Implementation

Tests first, in `libs/batman/src/engine_tests.rs` (unit tests on the engine,
virtual clock), then one `wayfinder-test` scenario:

1. A full record with a weaker unselected path admits a fifth neighbour with a
   higher TQ, in the weakest path's slot.
2. It does not admit one whose TQ is equal to or lower than the weakest.
3. The selected path is never displaced, even when the newcomer outranks
   every held path, or the selected path ties the weakest.
4. A stale path is displaced by any newcomer, whatever its TQ.
5. With proof required, an unproven newcomer does not displace a proven path,
   and does displace an unproven one with a lower TQ.
6. A displaced path that is heard again re-enters as a newcomer, with
   `interval_estimate_ms` 0.
7. `path_displacements` counts each displacement once and nothing else.
8. `wayfinder-test`: five relays to one originator, the fifth clean and heard
   last, the first four lossy. The node selects the fifth's path. Fails on
   `main`.

Files:

- `libs/batman/src/engine.rs`: `handle_ogm`, the
  `else if record.paths.len() < 4` arm. Factor the key `select_path` and
  `next_hop_unproven_ok` maximise into one function both call, and call it
  from the victim scan. The scan needs `&self` for the key and the record
  mutably for the write, so compute the victim's neighbour and the admission
  verdict first (as the prototype does) and borrow the record after.
- `libs/batman/src/lib.rs`: the `paths` field's doc says which four are kept.
- `libs/wayfinder/src/lib.rs`: the `path_displacements` accessor.
- `docs/design/implemented/`: this doc, on landing.

## 11. As implemented

`BatmanEngine::displace_weakest`, called from `handle_ogm` when a new path finds
the record full. `rank` is the one key it and `best_ranked` share.

Three points differ from §3 or settle what it left open:

- **Only a current OGM displaces**: one that advances the originator's
  high-water, or an exact copy of the newest. §5 claimed old copies never got
  this far. They do, because the stale check looks at the path the sender
  already holds and a newcomer holds none. Without the rule a recorded old OGM
  could push out a live backup. A free slot still takes an old copy (#164).
- **The next hop is re-selected before the victim is picked**, so the slot that
  is protected is the one in use now. The cached hop may have aged out since
  the last OGM.
- **The newcomer counts when the held paths are judged late** (design 34, and
  design 62 since), as it would with a fifth slot. Leaving it out measured the
  same.

### Measurements

`main` at `b41b0e57` against the implementation. Each run has the same field,
flow and OGM schedule on both. Intervals are 95% bootstraps over seeds.

Reroute sweep, adverts only, seeds 0–199 on two schedule draws (`--mac-offset` 0
and 1000), 394 runs a side:

| | `main` | this design |
|---|---|---|
| delivered, 10 s before the relay dies | 0.901 | 0.906 (+0.005 [−0.003, +0.012]) |
| delivered, failure to the end | 0.749 | 0.808 (**+0.059 [+0.048, +0.070]**) |
| reroutes that held 0.9 | 128 | 173 |
| median time to sustained delivery, runs that recovered | 5.1 s | 3.2 s |
| packets lost in loops, before and after | 20, 115 | 2, 39 |
| frames per radio per second | 12.97 | 12.97 |

The gain is the size §4 predicted under designs 34 and 41, on top of designs
47, 61 and 62, which came later.

Mobility sweep, seeds 0–39 on the same two draws, judged to 60 s, share of
reachable pairs:

| field, speed | working | in a loop |
|---|---|---|
| default, still | 95.5% → 97.2% | 0.028% → 0.047% [−0.011, +0.053] |
| default, 20 m/s | 94.1% → 97.1% | 0.029% → 0.019% [−0.042, +0.013] |
| deep, still | 71.5% → 77.9% | 0.160% → 0.371% [+0.133, +0.292] |
| deep, 20 m/s | 57.8% → 74.0% | 0.198% → 0.262% [−0.009, +0.127] |

(The loop intervals are for the change, in points.)

**Still fields loop more.** Judged for the sweep's full 120 s (forty seeds, one
draw), deep ones go from 0.130% to 0.406% ([+0.171, +0.390]) and the default
rise is not resolved (0.020% to 0.038%, [−0.007, +0.050]). Part of the rise on deep ones is the scorer, which
stops a walk at its first bad link and so never sees a loop behind it. Counting
loops whatever the links are, still deep fields go from 0.284% to 0.444% of
routes ([+0.049, +0.261]) and moving ones from 0.562% to 0.427%
([−0.249, −0.029]). The added loops are two nodes naming each other for up to
2 s, which `main` almost never shows. In the tables traced, a new round had
moved one of them onto the other's offer from the round before. That can
happen on `main` too, but there two strong neighbours seldom both have a slot
for the other. Closing it is a change to selection, not admission. Five rules
were tried and none delivered more packets, so wf-cims is closed without a fix.

**Captured relays cost more.** This is the largest cost measured. The
ml-engineer ran `compromised_sweep.py`'s episodes in the peer review of #563, on
`main` (`dabd549e`) and this design (`4922602e`), paired on fields, captured
radios, flows and schedules. A captured radio keeps relaying adverts and drops
every data frame. Seeds 0–19, `--mac-offset` 0 and 1000:

| captured radios | delivered under attack | change | change in delivery lost to the capture |
|---|---|---|---|
| 1, random | 0.764 → 0.773 | +0.009 [−0.029, +0.039] | +0.024 [−0.000, +0.054] |
| 4, random | 0.565 → 0.526 | −0.039 [−0.089, +0.006] | +0.067 [+0.021, +0.115] |
| 1, busiest relay | 0.730 → 0.694 | −0.036 [−0.084, +0.008] | **+0.070 [+0.032, +0.114]** |
| 4, busiest relays | 0.450 → 0.350 | **−0.100 [−0.148, −0.056]** | **+0.130 [+0.087, +0.177]** |

**Traced since** (wf-an5z has the method and the numbers). The best four paths
run through the busiest relays more often even with nobody captured: with four
picked, 46% of packets cross one with first-come slots and 59% with this design.
Those relays now always get a slot, and selection prefers them. About half of
the packets newly lost used to go straight to their destination and the rest
through another relay. Keeping the direct link in the record does not bring the
first half back. A build that never evicts it delivers 0.354 against 0.350
(+0.004 [−0.002, +0.012]), because where the link is held beside a relay with a
better TQ, 1% of packets use it. When the same radios fall silent, so the mesh
routes around them, this design delivers more than first-come slots do. So the
recommendation is still to accept the cost here. Routing cannot see a relay that
re-floods adverts and drops data, with or without this design; seeing it takes
evidence that data arrived, which is design 46's subject.
