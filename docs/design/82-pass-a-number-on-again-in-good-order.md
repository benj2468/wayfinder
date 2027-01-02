# 82: Pass a number on again once its route is in good order

**Status:** Proposed. Approved for implementation once this PR merges, with
every recommendation in §8.

**Scope:** the OGM arm of `BatmanEngine::handle_rx` (`libs/batman/src/engine.rs`),
which decides when a copy is re-flooded. **Not touched:** the wire (the packet,
its route status and TTL are the same), `rank`, `select_path`'s bounds, the
route status rules of design 73 §3.2, `withhold`, the router's re-flood hold
(design 61), any timer, and the delivery check (design 36).

Beans: `wf-2y2l` (the bug), `wf-121` (the wormhole it is part of).

---

## 1. Motivation

`attack_wormhole_joins_the_honest_way_twice` (`sim/scenarios/red_team.py`) is a
12-hop chain `hq`, `r1` … `r11`, `field`, with a keyless tunnel whose far end is
heard by `hq` and `r2` and whose near end by `field` and `r8`. It reads `GAP` on
main at 2d3d4b4, every seed from 0 to 9:

| | mean of seeds 0-9 | worst |
|---|---|---|
| delivered | 68.8% | 59% (seed 7) |
| the tunnel holds `field -> hq` | 22.9% of the time | 33% |

`wf-2y2l` splits the loss into an auth share (a refusal lapsing on design 36's
doubling schedule, about 8 to 10 points and by design) and a selection share
(10 to 26 points): `field` or `r8` keeps a refused tunnel hop while an honest
way exists. It lists three candidate causes and did not tell them apart, because
the simulator does not expose a path's route status.

### 1.1 What the trace shows

Seed 2, every 0.25 s, each node's paths to `hq` (number relative to the
high-water, TQ, TTL, status), through a throwaway `wayfinder-py` field that
exposes `last_ttl` and `route_status` (not committed; §9). Times are seconds
of simulation, and the wormhole opens at 30 s.

1. **45.25 s.** `r8` refuses both tunnel hops (`hq`, `r2`) and has no other path:
   `r7` is routing to `hq` *through* `r8`, into the tunnel, so `r8` holds no offer
   from it. `r8` passes `hq`'s numbers on with its own mark (`0xfe`), at TQ 0.
2. **45.75 s.** `field`'s only honest path, through `r11`, now carries `r8`'s
   mark. `field` follows only a mark lower than its own (`0xed`), so it ranks
   tier 0, behind the refused but alive `hq`. `field` returns to `hq`.
   Nothing else is possible here: that honest path really does run into the
   tunnel at `r8`. This is candidate 3 of the bean.
3. **49.00 s.** `r7` is back on `r6`, and `r8` hears its offer in good order
   (TQ 175), one number behind the tunnel's. `r8` keeps `hq`: a refused hop that
   brings the newest number yields only to an offer of that number (design 36
   §11.1). **51.00 s:** `r7`'s copy of the newest number arrives, and `r8` moves
   to `r7`. This is candidate 1, and it costs 2 s.
4. **51.00 s to 56.50 s.** The good-order route walks towards `field` **one hop
   per OGM number**: `r9` moves at 52.0, `r10` at 53.5, `r11` at 56.5. This is
   the largest part of the loss.
5. **56.50 s.** `r11` is on `r10`, in good order. `field`'s path through `r11`
   still reads `0xed`, `field`'s own mark, at TQ 0, because `r11` passed on the
   number `field` had sent (design 73 §3.2 rule 4). So `field` still ranks it
   tier 0 (candidate 2). It would switch at the next number `r10` brings `r11`,
   but at 58 s `field`'s refusal of `r2` lapses (the auth share), and the whole
   chain follows `field` back into the tunnel.

### 1.2 Why one hop per number

The tunnel brings each of `hq`'s numbers to the `field` side long before the
11-hop honest chain does. So every node from `r9` to `r11` hears each new number
first from its `field`-side neighbour, marked and at TQ 0, and passes it on
marked because the route it uses at that moment is itself marked. Then the
honest copy of the same number arrives from the other side. Selection moves to
it at once (a node that sent a mark may take status 2 of that number, design 73
§3.3), but **the number has already been passed on**. A node re-floods each
number once, so its neighbours hear about its new route only with the next
number, and the good news crosses one hop per OGM interval.

Design 73 §3.4 names this case among what its loop claim leaves out: "a node
that passes a number on before its own next hop has brought it."

## 2. Goals and non-goals

- **Goal:** when a node has passed number *n* on marked and then moves to a
  route in good order for the same *n*, its neighbours hear that at once, not
  one OGM interval per hop later.
- **Goal:** no new loop. The change must keep design 66's grid and design 73
  §10.1's ring counts no worse.
- **Non-goal:** the auth share of the loss. A refusal that lapses and is caught
  again 1.5 to 2.5 s later is design 36's, and `wf-2y2l` says it need not change.
- **Non-goal:** candidate 1 (`r8`'s 2 s). It is design 36 §11.1's guard against
  nodes that share a relay following each other's old offers, and 2 s a cycle is
  not worth reopening it.
- **Non-goal:** a second re-flood for any other change of route: a higher TQ, a
  route from status 1, or a move between two good-order routes. Those are what
  design 47's bound is for, and the rule here stays narrow enough for §4's
  argument to hold.

## 3. Design

In the OGM arm, after `refresh_selection` and `withhold`, a copy is also
re-flooded when it is not owed but **corrects** what this node last sent:

- it is of the number this node last passed on (`reflooded_seqno()`), and that
  number has left (`advertised_tq` is `Some`);
- what left was marked (`route_marked(advertised_status)`);
- the copy is status 2 (`ROUTE_IN_ORDER`), from a neighbour this node can send
  data to, is not stale for its path, and is not `doubtful`;
- and selection, just re-run, now names its sender as the next hop.

The re-flood is built exactly as an owed one is: the same `offered_path`, the same
`status_to_send`, which by rule 5 writes status 2 because the path brought this
very number, the same TQ clamp, the same `cap_ttl`, and the same hold in the
router. `pass_on` is not called: the number is already passed on, and its bound
stays. `note_reflooded` then raises `advertised_tq` and sets `advertised_status`
to status 2, as it does today when one interface sends status 2 and another a
mark. So from then on the node is held to the better offer it made.

A copy can correct a number only once: after the correction, `advertised_status`
is no longer marked.

## 4. Why this does not loop

Design 73 §3.4 sorts the offers of one number into M (marked), S (status 2, or
TQ above 0) and O (status 1 at TQ 0), and shows no ring stays inside one of them
or leaves M or S and comes back. The correction adds one thing: a node whose
offer of *n* was in M now also offers *n* in S.

- **The new offer is in S and is built on a hop in S.** Its route is the path
  whose status-2 copy of *n* just arrived. That is what design 73 requires of
  every offer in S.
- **Nobody moves on it who could not move on an offer in S today.** A node that
  sent a mark for *n* may already take any status-2 offer of *n* (§3.3's table).
  A node that sent status 2 is held by today's bound, so it takes the
  correction only if it offers more than that node advertised. Neither rule
  changes.
- **The node itself is held to what it offered.** `note_reflooded` keeps the
  higher TQ and status 2, so design 47's bound now applies to it as to any node
  in S.
- **An S offer of *n* is always built on an earlier S copy of *n*.** The correction
  comes from a copy that had already arrived. A ring inside S would need some
  node to take an offer built on its own, which today's bound forbids, because
  the TQ falls by the hop penalty along the way.

So a ring of one number still cannot close. What the correction removes is the
one case §3.4 left out: an offer in M that said less than the node's route
became.

## 5. What it does

Prototype: §9's diff on 2d3d4b4, the same scripts and seeds on both builds.

**The case it is for.** `attack_wormhole_joins_the_honest_way_twice`, seeds 0-9:

| seed | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | mean |
|---|---|---|---|---|---|---|---|---|---|---|---|
| delivered, main | 82% | 67% | 64% | 79% | 61% | 60% | 81% | 59% | 70% | 65% | 68.8% |
| delivered, §3 | 86% | 85% | 84% | 84% | 85% | 82% | 86% | 86% | 85% | 83% | 84.6% |
| tunnel holds the route, main | 9% | 25% | 27% | 12% | 31% | 33% | 9% | 33% | 23% | 27% | 22.9% |
| tunnel holds the route, §3 | 7% | 8% | 8% | 8% | 8% | 10% | 8% | 7% | 8% | 9% | 8.1% |
| verdict, §3 | HELD | HELD | GAP | GAP | HELD | GAP | HELD | HELD | GAP | GAP | |

Main reads `GAP` on all ten. With §3 half of the seeds read `HELD`. The other
five miss `_caught_everywhere`'s 85% over the whole run, by under a point to 3
points, and all ten deliver 90% or more in the last quarter. `wf-2y2l` put the ceiling with
the whole selection share won back at about 90%. So §3 wins back roughly three
quarters of that share, and about 5 points of it are left (§7).

**Every other wormhole case**, seeds 0-2 (`beside_lossy_links` is its own ten
seeds), main against §3:

| case | main | §3 |
|---|---|---|
| `overhears_two_members`, tunnel holds the route (4 and 6 hops) | 7-8%, 8-9% | 7%, 7-8% |
| `overhears_two_members`, delivered (6 hops) | 92-93% | 93% |
| `repeats_many_members` seed 1, 4 members | 86% | 87% |
| `blackhole`, `poses_as_the_only_way`, `heard_by_two_members`, `beside_a_medium_path`, `greyhole`, `forges_a_route_given_up`, `beside_lossy_links` | | identical to the digit |

No verdict changes except the four seeds of §5's first table.

**Loops and relay failures.** `sim/scenarios/reroute_sweep.py --seeds 40` (the
relay a flow crosses is powered off at 40 s, under four keep-alive settings; a
dead next hop is `unfit`, so it is marked too):

| | main | §3 |
|---|---|---|
| packets looped in the 10 s before the failure, keep-alive 500 ms | 2 | 0 |
| every other setting and column | | identical |
| frames per second per radio, keep-alive 500 ms | 16.47 | 16.46 |
| seed 7, keep-alive 500 ms | unhealthy, not restored | unhealthy, restored in 5.6 s |

**Unit and integration tests.** `cargo nextest run -p batman -p wayfinder-test`
passes with the change (593 tests), including design 66's grid
(`a_mesh_longer_than_the_tq_scale_does_not_loop`) and design 73's
`route_status_tests.rs`.

## 6. What it costs

- **Airtime.** One more OGM frame per node per interface, once for each number a
  node passed on marked and then found a route in good order for. A mark is
  written only while a next hop is refused or has missed its keep-alives, so on
  a mesh with nobody refused and no link failing it never happens. The sweep
  above shows no change in frames per radio.
- **Flash and RAM.** A few comparisons in the OGM arm. No state: everything the
  test reads (`advertised_tq`, `advertised_status`, `reflooded_seqno`) is
  already in `OriginatorRecord`.
- **Mixed versions.** No wire change. A node without §3 treats the second copy as
  it treats any copy of the high-water number: it updates that path and does not
  re-flood it, because the number is not owed. So an old relay gains nothing and
  loses nothing.

## 7. What it leaves

- **`wf-2y2l` stays open.** Five of seeds 0-9 still read `GAP`, 82% to 85%
  against 85%. Not traced: which of the remaining selection share is `r8`'s 2 s
  (candidate 1), `field` holding a path marked with its own bits until the next
  number (step 5 of §1.1), or something else. The implementation PR traces seed 5,
  the worst, with §9's accessor and writes the classes into the bean.
- **The auth share** (design 36's doubling) is unchanged, as `wf-2y2l` asks.

## 8. Decisions

1. **Which moves earn a second re-flood. Recommended: only from a mark to status
   2 of the same number (§3).** The alternative is any move that raises the
   offer (a higher TQ, or from status 1). That is a second flood on every change
   of route in a dense mesh, where per-number TQ jitter changes routes every
   round (the reason Trickle does not reset on it either), and §4's argument
   does not cover it.
2. **Whether the router drops the correction when the marked copy is still held
   and has not left on any interface. Recommended: no, always send it.** A held
   copy is rewritten by `refresh_reflood` when it leaves and would then say the
   same thing, so dropping the correction saves one frame. But it needs the
   router to look up its held queue by originator and number, the case is rare
   (a held copy waits milliseconds), and a copy that has left on one interface
   and not another needs the correction anyway. Measured cost is in §6.
3. **Whether the implementation PR completes `wf-2y2l`. Recommended: no.** It
   says `Part of wf-2y2l` and writes §5's table and seed 5's trace into the bean.
   The bean's "done when" (`HELD` over seeds 0-9) is not met by §3 alone, and
   lowering `_caught_everywhere`'s 85% is not this design's to decide.

## 9. For whoever builds it

**Failing tests first**, in `libs/batman/src/route_status_tests.rs`:

- A node whose next hop to `o` is refused passes number *n* on marked. Then a
  neighbour in good order brings *n* with status 2, and selection takes it. The
  node re-floods *n* again: status 2, TQ from that path, TTL capped to it.
- The same, but the node had passed *n* on with status 2 (nothing refused): the
  later copy, even with a higher TQ, is not re-flooded.
- The same as the first, but the good-order copy does not win selection (a
  better path is in use): no re-flood.
- After the correction, a third copy of *n* in good order from another neighbour
  is not re-flooded (`advertised_status` is no longer marked).
- A `wayfinder-test` chain on the virtual clock, like §1.1: the far end of a
  chain hears a good-order route within one OGM interval of the node beside the
  refused hop taking it, not one interval per hop.

**Then run**, and quote in the PR: the §5 tables, design 73 §10.1's ring counts
(its `rings` harness) for all eight cases, and `a_mesh_longer_than_the_tq_scale_does_not_loop`.
`just bench-alloc`, and `just bench-against main` for `host/ogm*`, since the OGM
arm is on the receive path.

**The prototype** measured in §5, on 2d3d4b4. It is written for measurement, not
review: it reads `best_next_hop` as cached by `refresh_selection`, and the
condition belongs in a named helper with a doc comment.

```rust
// After `if owed && doubtful && !withheld { … }`:
let corrects = !owed
    && !is_stale_for_path
    && from_usable
    && !doubtful
    && copy_status == ROUTE_IN_ORDER
    && self.originator_table.get(&orig_ident).is_some_and(|r| {
        r.advertised_tq.is_some()
            && route_marked(r.advertised_status)
            && r.reflooded_seqno() == incoming_seqno
            && r.best_next_hop == Some(frame.src)
    });
// …and the forward step's condition becomes:
if (corrects || (owed && !withheld)) && ogm.ttl > 1 {
```

The trace in §1.1 used a throwaway field on `wayfinder-py`'s `PyNeighborStats`
(`last_ttl` and `route_status`, taken from `NeighborStats` where `project` now
discards them). Exposing them for good is the ml-engineer's lane; `wf-2y2l`
already asks for it.
