# 66: Long paths at quality 0, ranked by hop count

**Status:** Implemented (`wf-z3r0`). Merging #581 accepted the recommendations in
§8. §9 has what was measured on the shipped code.

**Scope:** next-hop selection and the re-flood in `libs/batman` (`rank`,
`select_path`, `note_reflooded`, `handle_ogm`, `refresh_reflood`), for paths whose
TQ has reached 0. **Not touched:** paths with any TQ left, the hop penalty of 10,
every timer, and the wire format.

---

## 1. Motivation

Each hop takes 10 off a path's TQ, and the link's own losses take more. After
about 10 hops nothing is left: every path reads 0, they all tie, and a tie keeps
the next hop in use. Nothing then says which way the destination is, so radios
settle on next hops that point in a circle, and packets go round until their TTL
runs out.

On a 24 by 5 grid of still radios, 450 m apart, where every radio holds every
route, the share of packets delivered (4 seeds, 600 pairs):

| hops apart | pairs | today | lost in a loop |
|---|---|---|---|
| 0 to 7 | 332 | 100% | 0% |
| 8 to 11 | 106 | 97% | 3% |
| 12 to 15 | 85 | 64% | 36% |
| 16 to 19 | 55 | 46% | 53% |
| 20 to 23 | 22 | 20% | 80% |

Better links help only a little: at 40 dBm, where links read 252 to 255, 12 to 15
hops deliver 81%, and 20 to 23 hops deliver nothing (2 seeds).

This matters less if meshes stay near 32 radios, as design 65 (#573, not merged)
proposes, but it does not go away: a line of 13 radios is 12 hops long.

## 2. Goals and non-goals

- **Goal:** a settled mesh does not loop packets because a path is long.
- **Goal:** old and new radios can share a mesh.
- **Goal:** no change to any choice between paths that still have quality.
- **Non-goal:** telling a good long path from a bad one. At TQ 0 the shortest
  wins, whatever its links are like.
- **Non-goal:** the short loops of `wf-cims`, which happen at good quality.

## 3. Design

An OGM already carries a hop count. It leaves its originator with a TTL of 50
(`EMIT_TTL`) and each re-flood takes off one, so the TTL a copy arrives with says
how far it has come. The router reads it today only to stop floods and to
recognise an echo.

**State.** Two bytes, both `u8`:

- `NeighborStats::last_ttl`: the TTL of the OGM that set `last_tq`.
- `OriginatorRecord::advertised_ttl`: the TTL this node last re-flooded the
  newest seqno with. It is set and cleared together with `advertised_tq`, and
  like it keeps the highest value when several interfaces send.

**Ranking.** `rank` gains a last element: `last_ttl` if the path's
`effective_tq` is 0, and 0 otherwise. So between two paths at TQ 0 the shorter
one wins. A tie on that too keeps the next hop in use, as now.

**Holding to the advertised route.** Design 47 §11 lets a node that has
re-flooded a seqno move only to a neighbour that offered *more* than it did. An
offer at TQ 0 can never qualify today. It now does if it carries the newest
seqno, this node advertised 0 as well, and
`last_ttl > advertised_ttl`.

**The re-flood.** The first copy of a seqno triggers it, from any neighbour, and
today it goes out with that copy's TTL less one. The path it offers is the node's
own next hop, which may be another neighbour with a much lower TTL. So a re-flood
at TQ 0 never carries more than the chosen path does:

- If its TQ is 0, its TTL becomes the lower of the held one and the chosen path's
  `last_ttl` less one. If that is 0, it is not sent, as for a copy with a TTL of 1.
- Both places that write a re-flood do this: `handle_ogm` when the copy arrives, and
  `refresh_reflood` when it leaves.
- Above TQ 0 nothing changes.

**Echoes.** A neighbour recognises an echo of its own OGM by a TTL of exactly 49, so
a lowered TTL can hide one. Writing the chosen path's TTL on *every* re-flood was
tried, and it hurts: on seed 0, median quality at 4 to 7 hops fell from 43 to 19.
At TQ 0 only, the same median stays at 42. A copy heard straight from the originator
has a TTL of 50, the highest, so its path is chosen at 0 and the TTL stays 49, unless
that link cannot be used, has missed keep-alives, or reads 0 itself while another path
does not. Only then is the echo lost.

## 4. Why it does not loop

Take the radios that have re-flooded one seqno at TQ 0. Each sent a TTL at least one
below the TTL its next hop had offered it, and it later moves only to a neighbour that
offered more than it sent. **Every next hop therefore re-flooded a higher TTL than the
radio that uses it.** Follow next hops and the TTL only rises, so no circle can close.
A next hop that re-flooded a TQ above 0 is held by design 47's rule from there on.

**The cap is what makes this true.** Without it, one-way links close a loop:

1. A first hears the seqno from D with TTL `t`, over a link that works only from D to A.
   Selection cannot use D, so A's next hop is C, whose TTL is far lower.
2. A re-floods `t - 1`, which says it is much closer than it is.
3. C routes through E, and E hears A. A's TTL is above what E sent, so E moves to A:
   A → C → E → A.

This repeats every round while the link stays one-way. With the cap, A sends less than
C offered, which is below what E sent, and E does not move.

The argument holds only while each radio's chosen path carries that same seqno. It can
lapse, as design 47's rule can, when:

- the path in use still carries an older seqno, in the moments a round spreads;
- the next hop fails, which drops the hold so that the best remaining path wins.

An older radio is a third gap: it does not cap its re-flood, so step 2 can still
happen there (§7).

Loops from the two lapses last until a later seqno arrives, as today's short ones do.
For paths at 0, §5 tests them only on still grids and with one break in the mesh. Its
moving runs are ordinary fields, where few paths reach 0, so they say little about this.

**Edge cases**

- **Over 49 hops:** no OGM gets there, so there is no route, as now.
- **Missed keep-alives** also read as TQ 0, but `rank` compares keep-alives and
  lateness first, so a silent neighbour with a short path does not win.

## 5. Measurements

One simulator build with the rule switched at run time, so both sides met the
same fields, seeds and traffic. It is `agent/routing/long-path-ties-measure`, not
for merging; `long-paths/README.md` there has the commands and the raw results. The
cap was added later on the same branch. Its one difference from §3 is that a capped TTL
of 0 is still sent, which no path here is long enough to reach.

**The long grid.** Packets delivered, today and with the rule:

| hops apart | settled | strong links | 4 of 5 radios in column 12 die |
|---|---|---|---|
| 8 to 11 | 97 → **100%** | 100 → 100% | 66 → 68% |
| 12 to 15 | 64 → **100%** | 81 → **100%** | 22 → **56%** |
| 16 to 19 | 46 → **100%** | 44 → **100%** | 6 → **46%** |
| 20 to 23 | 20 → **100%** | 0 → **100%** | 9 → **56%** |
| seeds | 4 | 2 | 2 |

The rule leaves at most 0.3% of packets looping at any distance on the settled grid,
and none in the other two runs. In the broken runs the radios die at 62 s and packets
are sent from 60 to 82 s. What is still lost there is lost on the air, probably most of
it sent to a dead radio before the routes move.

**One-way links.** The same grid, 4 seeds, delivered / lost in a loop:

| hops apart | today | rule without the cap | **rule** | **rule, half the radios updated** |
|---|---|---|---|---|
| *12 radios heard 5 cells away, hearing nothing back* | | | | |
| 8 to 11 | 93 / 7% | 98 / 2% | **99 / 1%** | 97 / 3% |
| 12 to 15 | 73 / 26% | 86 / 13% | **98 / 2%** | 87 / 12% |
| 16 to 19 | 55 / 45% | 76 / 24% | **96 / 4%** | 75 / 25% |
| 20 to 23 | 36 / 64% | 61 / 39% | **96 / 4%** | 75 / 25% |
| *30% of neighbour pairs work one way only* | | | | |
| 8 to 11 | 89 / 9% | 98 / 0% | **98 / 0%** | not run |
| 12 to 15 | 50 / 47% | 97 / 1% | **96 / 1%** | not run |
| 16 to 19 | 27 / 72% | 100 / 0% | **99 / 1%** | not run |
| 20 to 23 | 39 / 57% | 95 / 0% | **96 / 0%** | not run |

With one-way neighbours, most of what is not delivered and did not loop had no route.

The loop of §4 needs a one-way link that saves several hops, so it shows with the
far-heard radios and not with one-way neighbours. The cap removes most of it. We did not
trace the 2 to 4% that still loop.

**Half the radios updated,** links two-way, 4 seeds: 99, 96, 87 and 78% delivered at
8 to 11, 12 to 15, 16 to 19 and 20 to 23 hops, against 97, 64, 46 and 20% with none.

**Ordinary fields, where few paths reach 0.** Delivery does not move. Changes are
in points, with a 95% bootstrap interval over seeds:

| what | runs | today | change |
|---|---|---|---|
| routes in a loop, deep still fields, seeds 0–39 / 40–79 | 40 / 40 | 0.406 / 0.312% | +0.008 (−0.019 to +0.035) / +0.004 (+0.000 to +0.009) |
| routes in a loop, deep at 20 m/s, seeds 0–39 / 40–79 | 40 / 40 | 0.257 / 0.229% | +0.006 (−0.006 to +0.020) / +0.008 (−0.001 to +0.022) |
| routes in a loop, default fields, still or 20 m/s | 160 | 0.016 to 0.038% | at most +0.001 |
| delivered, deep still fields | 60 | 54.8% | +0.0 (−0.3 to +0.3) |
| delivered, deep fields at 20 m/s | 60 | 53.2% | +0.0 (−0.2 to +0.2) |
| packets lost in a loop, deep fields at 20 m/s | 60 | 0.07% | +0.04 (+0.01 to +0.09) |
| delivered in the 30 s after a relay dies | 156 | 81.6% | −0.1 (−0.3 to +0.1) |
| the same, keep-alives at 1 s | 156 | 82.8% | −0.2 (−0.4 to 0.0) |
| slow LoRa, adverts every 300 s, 4 / 8 / 14 sensors | 30 each | 97 / 93 / 78% | 0 / 0 / −0.0 (−0.2 to 0.0) |
| slow LoRa, adverts every 60 s, 4 / 8 / 14 sensors | 30 each | 80 / 22 / 8% | 0 / −0.1 (−1.4 to +1.3) / +0.2 (−0.4 to +0.8) |

Loops may rise very slightly on deep fields: every estimate of routes in a loop leans up,
by at most 0.01 points, and packets lost in a loop when moving go from 0.07 to 0.11%. Delivery does not move with it.

**Not measured:** a long mesh that moves, a long LoRa mesh, a far-heard radio whose
keep-alives lapse, and real radios.

## 6. Alternatives

- **Take 3 off per hop instead of 10** (design 65 §4.2). It moves the limit and
  does not remove it: at 20 to 23 hops 36% of packets still loop. It also changes
  every short route. Loops on deep fields go from 0.2–0.4% of routes to 1.8–2.6%,
  and on default fields from 0.02–0.04% to 0.2–0.5%. It does find more
  working routes on deep fields (+2.7 to +3.7 points), but delivery there does not
  clearly follow: +0.6 (−0.0 to +1.2) still, −0.3 (−0.8 to +0.3) moving.
- **Both together.** The loop counts are those of the penalty of 3 alone.
- **A penalty that shrinks as TQ falls** (`wf-z3r0`). Measured earlier: it loops
  more than today, and old and new radios would compare TQs on two scales.
- **Refuse a route at TQ 0.** That also loses the packets that arrive today, 64%
  of them at 12 to 15 hops.
- **Add a hop count to the OGM.** The TTL already is one.

## 7. Versions, security and cost

- **Wire and mixed versions.** Nothing changes on the wire. Each radio decides
  for itself, and OGMs from old radios carry the same TTL. A path that crosses an
  old radio can still loop there, and an old radio can draw a new one into the loop of
  §4, so the full gain needs every radio updated. Pooled over seeds, no distance
  of 8 hops or more did worse half updated than with none updated, one-way links included (§5).
- **Security.** The TTL is not signed, because every relay changes it, and
  neither is the TQ. A hostile relay could claim a high TTL to win a tie at 0,
  but claiming any TQ above 0 already beats every such path, so it gains nothing.
- **RAM: none.** Both bytes fit in existing padding: `NeighborStats` stays 20 B,
  and `embedded_router_size_is_pinned` and `a_board_profile_engine_fits_a_board`
  pass unchanged.
- **Flash and time: not measured.** One comparison per path. The implementation
  measures the WL55, the tightest board, and `just bench-against main`.
- **Observability.** The route still reports TQ 0 and its next hop. `last_ttl`
  joins the other per-path fields that `NeighborStats` exposes in the router;
  showing it over the management API is a separate change, not needed here.

**Tests the implementation starts from:** of two paths at 0, the higher TTL wins;
with TQ left, the TTL changes nothing; after a re-flood at 0, an offer with a
higher TTL on the same seqno is taken, and an equal or lower one, or one on an
older seqno, is not; a first copy from a neighbour selection cannot use goes out with a
TTL below the chosen path's, both when written and when refreshed, and does not let a
third radio route back through the re-flooder; above TQ 0 the re-flood's TTL is
unchanged; and in `wayfinder-test`, a mesh longer than the TQ scale
delivers end to end. The existing `batman`, `wayfinder` and `wayfinder-test`
suites (1,166 tests) already pass with the prototype's rule on.

## 8. Decisions

All three accepted as recommended, by the merge of #581 (2026-12-26).

1. **Rank paths at TQ 0 by the TTL their OGM arrived with, and let that TTL
   release the hold.** Recommended: yes.
2. **At TQ 0, never re-flood a TTL above the chosen path's, less one.** Recommended:
   yes. Without it, far-heard one-way radios make 13 to 39% of packets at 12 hops and
   more loop.
3. **Keep the hop penalty at 10.** Recommended: yes. Three loops more on the
   short routes most meshes have.

## 9. As built

The code follows §3. Two things to know when reading it:

- `advertised_ttl` is 0 while nothing has been re-flooded, and is read only when
  `advertised_tq` is `Some(0)`.
- A re-flood capped to a TTL of 0 is dropped in both places that write one. The
  prototype behind §5 sent it.

**The long grid again, on the shipped code** (4 seeds each, delivered / lost in a
loop). It matches the capped prototype at every distance, for both grids:

| hops apart | settled | 12 far-heard one-way radios |
|---|---|---|
| 8 to 11 | 100 / 0% | 99 / 0.8% |
| 12 to 15 | 100 / 0% | 98 / 2.0% |
| 16 to 19 | 100 / 0% | 96 / 3.9% |
| 20 to 23 | 100 / 0.3% | 96 / 4.1% |

The rest of §5 was not run again.

**Cost**, which §7 left open:

- **WL55 flash:** 222,820 to 223,068 B, 248 B more. Statics are unchanged at 32,100 B,
  and the stack gate passes.
- **Time:** receiving an OGM and forwarding a unicast each take 0 to 3% longer in
  `packet_path`, about the noise between two runs.
