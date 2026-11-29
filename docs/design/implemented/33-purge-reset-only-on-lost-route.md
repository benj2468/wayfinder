# Design: only a lost route resets Trickle on a purge

**Status:** Implemented. Fixes #145; Ben chose §9's A on #157. The
measurements below come from a prototype that is not for merge (§4,
"Reproducing"); the implementation reproduced the **route** figures on #154's
base columns.

**Scope:** when `BatmanEngine::purge_stale` (`libs/batman/src/engine.rs`)
latches `topology_changed`, and the doc comments that describe it. No wire
change, no new state in the engine, no change to path ageing, next-hop
selection, forwarding or the Trickle bounds.

## 1. Motivation

`purge_stale` resets every OGM timer to `i_min` when it prunes **any** path,
including an alternate whose originator stays reachable on the same next hop.
`libs/batman/CLAUDE.md` allows a reset only when this node's own state changed,
and names "a route lost by `purge_stale`". The code is wider than the rule.

On a steady mesh these resets are for nothing: in every steady-state run of §4,
paths were pruned and no purge lost a route. Design 29 (#133, implemented in #154) makes
such purges about four times as common, and its extra airtime comes from them
(§4).

## 2. Design

`purge_stale` latches `topology_changed` when, and only when, the purge:

1. evicts an originator record (today's `len() != before`), or
2. leaves an originator that had a selected next hop (`best_next_hop` is
   `Some` before the purge) with none after `recompute_all_best`.

That is the definition of "a route lost by `purge_stale`". The second case is a
record that keeps paths but none that can be selected, for example because no
remaining neighbour holds a current next-hop proof.

These do **not** reset:

- pruning a path that was not selected;
- pruning the selected path when another one takes over. The route survives,
  and `libs/batman/CLAUDE.md` already says a changed next hop toward another
  originator is not an inconsistency.

Implementation: `refresh_selection` reports whether it took `best_next_hop`
from `Some` to `None`, `recompute_all_best` reports whether any record did, and
`purge_stale` latches on that or on an eviction. Its other callers ignore the
result.

This is chosen over comparing a snapshot taken before the `retain` with the
state after it. `refresh_selection` is the only writer of `best_next_hop`, so it
sees the transition where it happens, with no second pass and no per-originator
state to hold between two passes (a field in the record, or up to
`MAX_ORIGINATORS` entries on the stack). The prototype of §4 compares snapshots;
the two give the same reset decision, because a record that is evicted resets by
case 1 anyway.

The doc comment on `purge_stale`, and the module doc of `trickle.rs` (which
still lists "a changed next hop" as a reason to reset), are corrected in the
same change.

## 3. Goals and non-goals

- **Goal:** the code does what the stated rule says, and the steady-state
  airtime design 29 added is recovered.
- **Non-goal:** faster failover. §4 shows the extra resets shorten some
  outages. Keeping them for that would be an unstated, untuned beacon-rate
  increase. The settings for faster ageing are `i_max` and keep-alives, though
  keep-alives only help when sent much more often than by default (§4).
- **Non-goal:** resets from other sources (`handle_ogm`, local group changes).

## 4. Measurements

The prototype is today's `purge_stale` with the reset condition selected by an
environment variable. **any** is today's rule, **route** is §2, **never** (a
control) never resets from a purge. Bases: `main` at `a63aa3ba`, and #154's
head `1b5b5505` (design 29 implemented).

### Reproducing

The prototype and scripts are on two branches that are not for merge. Each is
one of the bases above plus `experiments/design33/`:

| base | branch | commit |
|---|---|---|
| `main` | `agent/routing/purge-reset-prototype` | `982dd059` |
| #154 | `agent/routing/purge-reset-prototype-154` | `54c1cc3e` |

Check one out and run `experiments/design33/run.sh 60` (`main`) or
`experiments/design33/run.sh 30` (#154). The argument is the number of
`failover.py` seeds. The script rebuilds the sim extension, then runs every
rule: `measure.py air` (airtime), `chain.py` (the upstream-loss meshes) and
`measure.py fail` (relay loss). Bytes/s is the change in `Node.tx_bytes` from
60 s to the end of the run, summed over all nodes and divided by nodes times
seconds; frames/s is the same over `Node.tx_frames`.

### Steady-state airtime

Everything each node transmits, as frames per second / frame bytes per second
(no PHY overhead), no data traffic. 3x4 is the grid of
`sim/scenarios/failover.py` (60-600 s, seeds 0-9); 7x7 is the grid of
`sim/scenarios/scale.py` (60-300 s, seeds 0-2). Resets are the mean number of
purge resets per run, summed over the nodes.

| mesh | `main` any | `main` route | #154 any | #154 route |
|---|---|---|---|---|
| 3x4 open | 7.90 / 325, 10 resets | 7.85 / 323, 0 | 8.05 / 331, 46 | 7.85 / 323, 0 |
| 7x7 open | 6.60 / 276, 21 | 6.39 / 267, 0 | 7.29 / 305, 91 | 6.39 / 267, 0 |
| 3x4 authenticated | 12.54 / 2394, 12 | 12.49 / 2379, 0 | 12.71 / 2440, 51 | 12.48 / 2378, 0 |
| 7x7 authenticated | 7.95 / 1884, 23 | 7.72 / 1822, 0 | 8.69 / 2083, 101 | 7.69 / 1814, 0 |

On #154 the 7x7 grids send 12-13% fewer bytes. With this rule, #154 sends no
more than `main` does with it.

### A contended LoRa channel (measured at implementation)

Added after acceptance. `sim/scenarios/crowded_lora.py`, one run of
`run_point` per seed, seeds 0-4, means; `main` at `1c8f1dd3` without and with
§2. Amplification is advert airtime over the quiet-channel steady state.

| adverts, sensors | delivery, any → route | amplification | queue drops |
|---|---|---|---|
| 60 s, 4 | 0.926 → 0.941 | 0.98 → 0.96 | 32 → 0 |
| 60 s, 8 | 0.565 → 0.647 | 0.55 → 0.55 | 2315 → 1242 |
| 60 s, 14 | 0.304 → 0.478 | 0.34 → 0.33 | 11099 → 5120 |
| 60 s, 20 | 0.197 → 0.364 | 0.24 → 0.24 | 23128 → 10313 |
| 300 s, 4 | 0.969 → 0.993 | 1.24 → 0.98 | 0 → 0 |
| 300 s, 8 | 0.878 → 0.922 | 1.39 → 0.98 | 0 → 0 |
| 300 s, 14 | 0.678 → 0.770 | 1.58 → 1.14 | 920 → 23 |
| 300 s, 20 | 0.532 → 0.654 | 1.17 → 1.11 | 3524 → 629 |

Delivery is higher at every point. The saving is much larger than on the
meshes above, because lossy links prune paths all the time. At 60 s with 8 or
more sensors the duty cycle caps the airtime under either rule; why the queue
drops still halve has not been traced.

### Losing an upstream (the design 29 §6 meshes)

Authenticated, seeds 0-19, a link cut at 60 s. **redundant** is
`hq - a - y - r - field` plus `hq - b1 - b2 - x - r` with `a - y` cut and a
10 packets/s stream `field -> hq`. **chain** is `hq - r1 - r2 - r3 - field`
with `r1 - r2` cut, which partitions it. `main`'s base reproduces design 29's
figures (7.9 s, 0.79).

| measurement | `main` any | `main` route | #154 any | #154 route |
|---|---|---|---|---|
| redundant: delivery restored, median / max (s) | 7.9 / 12.4 | 7.9 / 12.4 | 8.5 / 17.2 | 9.4 / 9.5 |
| redundant: delivery over 60-98 s, mean | 0.784 | 0.773 | 0.776 | 0.753 |
| redundant: two-node loop, median (s) | 3.95 | 4.10 | 0 | 0 |
| chain: `field` drops the route, median / max (s) | 9.75 / 9.75 | 9.75 / 9.75 | 9.75 / 10.65 | 9.75 / 10.65 |

**This is the cost.** On #154 the median outage on the redundant mesh is 0.9 s
longer and mean delivery 2.3 points lower. The worst seed is 7.7 s shorter.
On #154, **never** gives the same figures as **route**: in these meshes no reset
for a lost route changes the outcome. (**never** was not run on `main`.)

### Losing a relay (`failover.py`)

The 3x4 grid with the relay carrying `team -> hq` powered off. Time to restored
delivery in seconds, mean / median / max. "auth" is the same grid with every
node enrolled. `main` ran seeds 0-59, #154 seeds 0-29 (one authenticated seed
of those has no figure in some rows).

| mesh | `main` any | `main` route | #154 any | #154 route |
|---|---|---|---|---|
| open | 5.50 / 7.70 / 9.40 | 6.18 / 8.30 / 8.50 | 5.33 / 6.25 / 9.20 | 6.69 / 8.30 / 8.50 |
| open, `keepalive_ms=5000` | 5.55 / 7.60 / 8.70 | 5.46 / 6.70 / 8.40 | 5.00 / 5.70 / 8.90 | 5.06 / 5.70 / 8.40 |
| open, `keepalive_ms=250` | 0.56 / 0.60 / 1.30 | 0.55 / 0.60 / 0.60 | 0.51 / 0.50 / 0.70 | 0.53 / 0.60 / 0.60 |
| auth | 3.17 / 4.50 / 5.30 | 3.27 / 4.50 / 5.30 | 3.42 / 5.00 / 5.20 | 3.70 / 5.00 / 5.20 |
| auth, `keepalive_ms=5000` | 3.69 / 5.00 / 5.40 | 3.46 / 5.00 / 5.40 | 3.76 / 5.00 / 5.30 | 3.55 / 4.85 / 7.00 |
| auth, `keepalive_ms=250` | 0.56 / 0.55 / 0.80 | 0.57 / 0.60 / 0.90 | 0.51 / 0.50 / 0.70 | 0.51 / 0.50 / 0.60 |

Keep-alives are opt-in per link (`tx_keepalive`) and off by default. Their
default cadence, once enabled, is 5 s (`DEFAULT_KEEPALIVE_INTERVAL`).

- **Default configuration (no keep-alives): open-mesh failover is slower.** The
  mean rises by 0.7 s on `main` and 1.4 s on #154, and the median by 0.6 s and
  2.05 s. More runs land in the slow (about 8 s) mode; the worst case is no
  higher. Authenticated meshes move by 0.3 s or less in the mean. Why the extra
  resets help has not been traced.
- **`keepalive_ms=5000` (the default cadence):** the two rules are within 0.25 s
  of each other in the mean, in either direction. The worst case of one #154
  authenticated run set is higher under **route** (7.0 s against 5.3 s).
  Recovery still takes seconds: this cadence does not buy fast failover.
- **`keepalive_ms=250`:** about 0.5 s under either rule. This is 20 times the
  default cadence. Neither its airtime cost nor that of 5000 was measured here;
  the airtime table above is without keep-alives.

The cost here and the largest saving above are on different grids: this one is
3x4, where the saving is about 2.5%. Failover was not measured on 7x7.

### Tests

On #154 with the prototype's **route** rule, all 775 `batman`, `wayfinder` and
`wayfinder-test` tests pass. So no existing test depends on the extra resets,
and none pins the new behaviour. The sim suite was not run.

## 5. Correctness and edge cases

- **A lost route still resets.** Both ways of losing one by ageing are covered
  (§2).
- **One new reset.** Case 2 does not require that a path was pruned. If an
  originator's next-hop proof lapses and the purge is the first to re-select, it
  clears the cached next hop and now resets, where today it does nothing unless
  something was also pruned. That is a lost route, so it is wanted. The
  prototype behaves this way, and it caused no steady-state reset in §4.
- **A route cleared by `handle_ogm`** (it re-selected and found nothing) is
  already `None` when the purge looks, so the purge does not reset for it until
  the record is evicted. Today an unrelated prune in the same purge would.
- **A silent change of next hop.** `handle_ogm` already skips stale paths when
  it re-selects, so a dead selected path can be replaced before any purge sees
  it. Under this rule that change causes no reset, which agrees with the stated
  rule about changed next hops.
- **A dead neighbour** is announced when its record is evicted, as today.
- **Table-full eviction** (#104) does not go through this path and is unchanged.
- **Learned intervals.** Path ageing is learned from OGM spacing, so fewer
  resets mean longer learned intervals and, for some paths, later ageing. This
  is the likely cause of the cost in §4; it has not been traced.
- **Mixed versions:** none. This is local timing; nodes running either rule
  interoperate.
- **Footprint:** no new fields in `CentralRouter`.

## 6. Observability

The OGM schedule read already reports each interface's current Trickle
interval, which is where this change shows. No new metric.

## 7. Alternatives considered

- **Keep today's rule and change `CLAUDE.md` to match.** Not recommended: it
  keeps 12-13% extra bytes on a 49-node mesh under design 29, paid all the
  time, to shorten some outages by an amount no setting controls (§9).
- **Reset when a selected next hop changes.** Rejected: it contradicts the
  stated rule, and a check inside `purge_stale` would miss the changes that
  `handle_ogm` makes first (§5). Prototyped on `main` only, with a
  20-seed failover run on the open grid: same figures as **route**.
- **Reset when a direct neighbour's path is pruned** (the mirror of "a new
  neighbour resets"). Prototyped on `main` only: the open-grid failover figures
  were no better than **route**.
- **Rate-limit the purge reset.** Adds a constant and state to keep a reset
  that has no stated purpose.

## 8. Acceptance bar

For the implementing PR:

- Engine unit tests: pruning an alternate does not reset; pruning the selected
  path while another survives does not reset; pruning the last path does;
  a record left with only unselectable paths does, with or without a path
  pruned in the same purge.
- The §4 airtime on #154's 7x7 grids (or `main`, once it merges) within 2% of
  the **route** column.
- The §4 redundant mesh and `failover.py` means within 10% of the **route**
  figures on the same seeds.

Both are measured with the §4 harness: apply the implementation to the branch
for its base, drop the prototype's `engine.rs` change, and run the scripts (they
ignore `WF_PRUNE_RULE` then, so one rule's pass is enough).

The change touches only `purge_stale`, so it does not need #154 merged first.
If it lands before #154, #154 never pays the extra airtime.

## 9. Decision for Ben

Which do you want?

- **A. Accept §2 (recommended).** 12-13% fewer bytes on #154's 49-node grids
  (2.5% on 12 nodes). On a default configuration, which sends no keep-alives,
  the price is slower failover: on an open 3x4 grid up to 1.4 s in the mean and
  2.05 s in the median (#154; 0.7 s and 0.6 s on `main`), at most 0.3 s in the
  mean on an authenticated one, and 0.9 s in the median on the redundant mesh.
  The recommendation rests on three things. The airtime is paid by every node
  all the time and grows with mesh size, while the cost is paid only when a
  relay is lost. The slow (about 8 s) outcome already happens under today's
  rule: **route** makes it more frequent but does not raise the worst case in
  any default-configuration row. And a reset triggered by an unrelated prune is
  not something an operator can predict or tune. An operator who needs fast
  failover needs keep-alives far faster than the 5 s default (250 ms gave about
  0.5 s); enabling them at the default is not enough.
- **B. Keep today's resets.** Close #145 and write into
  `libs/batman/CLAUDE.md` that any pruned path resets, as a deliberate beacon
  cost. Reasonable if your meshes are small, are open, run without keep-alives,
  and outage length matters more than airtime.

## 10. Key file map

- `libs/batman/src/engine.rs`: `purge_stale`, `recompute_all_best`,
  `refresh_selection`; tests beside the other Trickle reset tests.
- `libs/batman/src/trickle.rs`: module doc.
- `libs/batman/CLAUDE.md`: the `Trickle` bullet already states the rule.
