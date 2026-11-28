# Design: only a lost route resets Trickle on a purge

**Status:** Proposed. Fixes #145. Not implemented; the measurements below come
from a throwaway prototype that is not on any branch.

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

Implementation: before the `retain`, note which originators have a selected
next hop; after `recompute_all_best` and the eviction, check whether any of
them has none. It can be one `bool` per record computed in two passes, or a
check inside `recompute_all_best` that reports a `Some` to `None` transition.
Either way it adds no table, and no allocation. The doc comment on
`purge_stale`, and the module doc of `trickle.rs` (which still lists "a changed
next hop" as a reason to reset), are corrected in the same change.

## 3. Goals and non-goals

- **Goal:** the code does what the stated rule says, and the steady-state
  airtime design 29 added is recovered.
- **Non-goal:** faster failover. §4 shows the extra resets shorten some
  outages. Keeping them for that would be an unstated, untuned beacon-rate
  increase; an operator who wants faster ageing has `i_max` and keep-alives.
- **Non-goal:** resets from other sources (`handle_ogm`, local group changes).

## 4. Measurements

The prototype is today's `purge_stale` with the reset condition selected by an
environment variable. **any** is today's rule, **route** is §2, **never** (a
control) never resets from a purge. Bases: `main` at `a63aa3ba`, and #154's
head `1b5b5505` (design 29 implemented).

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
| open, `keepalive_ms=250` | 0.56 / 0.60 / 1.30 | 0.55 / 0.60 / 0.60 | 0.51 / 0.50 / 0.70 | 0.53 / 0.60 / 0.60 |
| auth | 3.17 / 4.50 / 5.30 | 3.27 / 4.50 / 5.30 | 3.42 / 5.00 / 5.20 | 3.70 / 5.00 / 5.20 |
| auth, `keepalive_ms=250` | 0.56 / 0.55 / 0.80 | 0.57 / 0.60 / 0.90 | 0.51 / 0.50 / 0.70 | 0.51 / 0.50 / 0.60 |

**Without keep-alives, open-mesh failover is slower on average:** by 0.7 s on
`main` and 1.4 s on #154. More runs land in the slow (about 8 s) mode; the
worst case is no higher. With keep-alives there is no clear difference, and
authenticated meshes move by 0.3 s or less in the mean. Why the extra resets
help has not been traced.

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

The change touches only `purge_stale`, so it does not need #154 merged first.
If it lands before #154, #154 never pays the extra airtime.

## 9. Decision for Ben

Which do you want?

- **A. Accept §2 (recommended).** 12-13% fewer bytes on #154's 49-node grids
  (2.5% on 12 nodes), at the cost of the slower failover in §4: up to 1.4 s in
  the mean on an open 3x4 grid without keep-alives, and 0.9 s in the median on
  the redundant mesh. The recommendation rests on airtime being paid by every
  node all the time and growing with mesh size, while keep-alives already buy
  fast failover (about 0.5 s) under either rule.
- **B. Keep today's resets.** Close #145 and write into
  `libs/batman/CLAUDE.md` that any pruned path resets, as a deliberate beacon
  cost. Reasonable if your meshes are small, run without keep-alives, and
  outage length matters more than airtime.

## 10. Key file map

- `libs/batman/src/engine.rs`: `purge_stale`, `recompute_all_best`,
  `refresh_selection`; tests beside the other Trickle reset tests.
- `libs/batman/src/trickle.rs`: module doc.
- `libs/batman/CLAUDE.md`: the `Trickle` bullet already states the rule.
