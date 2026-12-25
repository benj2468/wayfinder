# 66: Long paths at quality 0, ranked by hop count

**Status:** Proposed. Merging accepts the recommendations in §8. `wf-z3r0` is the
bean that builds it.

**Scope:** next-hop selection in `libs/batman` (`rank`, `select_path`,
`note_reflooded`), for paths whose TQ has reached 0. **Not touched:** paths with
any TQ left, the hop penalty of 10, every timer, and the wire format.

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

**The re-flood does not change.** It keeps the TTL of the copy that triggered it,
less one. Writing the chosen path's TTL there instead was tried, and it hurts:
a neighbour recognises an echo of its own OGM by a TTL of exactly 49, so changed
TTLs hide echoes, and echo ratios fall. On seed 0, median quality at 4 to 7 hops
fell from 43 to 19.

## 4. Why it does not loop

Take the radios that have re-flooded one seqno at TQ 0. A radio that first heard
it with TTL `t` re-floods it with `t - 1`. Its next hop is the path at 0 with the
highest TTL, so that path offered at least `t`, and later moves need an offer
above `t - 1`. **Every next hop therefore re-flooded a higher TTL than the radio
that uses it.** Follow next hops and the TTL only rises, so no circle can close.

It holds only while each radio's chosen path carries that same seqno. It can
lapse, as design 47's rule can, when:

- the path in use still carries an older seqno, in the moments a round spreads;
- the next hop fails, which drops the hold so that the best remaining path wins.

Those loops last until a later seqno arrives, as today's short ones do. §5
measures both cases together, with moving radios and with a break in the mesh.

**Edge cases**

- **Over 49 hops:** no OGM gets there, so there is no route, as now.
- **Missed keep-alives** also read as TQ 0, but `rank` compares keep-alives and
  lateness first, so a silent neighbour with a short path does not win.

## 5. Measurements

One simulator build with the rule switched at run time, so both sides met the
same fields, seeds and traffic. It is `agent/routing/long-path-ties-measure`, not
for merging; `long-paths/README.md` there has the commands and the raw results.

**The long grid.** Packets delivered, today and with the rule:

| hops apart | settled | strong links | half the radios updated | 4 of 5 radios in column 12 die |
|---|---|---|---|---|
| 8 to 11 | 97 → **100%** | 100 → 100% | 100% | 66 → 65% |
| 12 to 15 | 64 → **100%** | 81 → **100%** | 94% | 22 → **48%** |
| 16 to 19 | 46 → **100%** | 44 → **100%** | 100% | 6 → **50%** |
| 20 to 23 | 20 → **100%** | 0 → **100%** | 75% | 9 → **38%** |
| seeds | 4 | 2 | 2 | 2 |

With the rule, no packet was counted as looped in the settled, strong-link or
broken runs. In the broken runs the radios die at 62 s and packets are sent from
60 to 82 s, so most of what is still lost is sent to a dead radio before the
routes move.

**Ordinary fields, where few paths reach 0.** Nothing moves clearly. Changes are
in points, with a 95% bootstrap interval over seeds:

| what | runs | today | change |
|---|---|---|---|
| routes in a loop, deep still fields, seeds 0–39 / 40–79 | 40 / 40 | 0.406 / 0.312% | +0.004 (−0.024 to +0.031) / +0.007 (−0.000 to +0.021) |
| routes in a loop, deep at 20 m/s, seeds 0–39 / 40–79 | 40 / 40 | 0.257 / 0.229% | −0.002 (−0.022 to +0.018) / +0.009 (−0.002 to +0.023) |
| routes in a loop, default fields, still or 20 m/s | 160 | 0.016 to 0.038% | at most +0.001 |
| delivered, deep still fields | 60 | 54.8% | +0.1 (−0.1 to +0.3) |
| delivered, deep fields at 20 m/s | 60 | 53.2% | −0.0 (−0.3 to +0.3) |
| delivered in the 30 s after a relay dies | 156 | 81.6% | −0.0 (−0.1 to +0.1) |
| the same, keep-alives at 1 s | 156 | 82.8% | −0.1 (−0.3 to 0.0) |
| slow LoRa, adverts every 300 s, 4 / 8 / 14 sensors | 30 each | 97 / 93 / 78% | 0 in every run |
| slow LoRa, adverts every 60 s, 4 / 8 / 14 sensors | 30 each | 80 / 22 / 8% | 0 / +0.3 (−1.1 to +1.7) / +0.5 (−0.0 to +1.0) |

**Not measured:** a long mesh that moves, a long LoRa mesh, and real radios.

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
  old radio can still loop there, so the full gain needs every radio updated. In
  the two mixed runs no distance did worse than with none updated.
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
older seqno, is not; and in `wayfinder-test`, a mesh longer than the TQ scale
delivers end to end. The existing `batman`, `wayfinder` and `wayfinder-test`
suites (1,167 tests) already pass with the prototype's rule on.

## 8. Decisions

1. **Rank paths at TQ 0 by the TTL their OGM arrived with, and let that TTL
   release the hold.** Recommended: yes.
2. **Keep the hop penalty at 10.** Recommended: yes. Three loops more on the
   short routes most meshes have.
