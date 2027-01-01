# Design: do not send or count `OgmEcho` on an authenticated mesh

**Status:** Proposed. Merging it accepts §6's recommendation: design 41
§9.2's option A is not built, `wf-231` is scrapped (in the same PR), and this
doc stays as the record of why.

**Scope:** a decision, with a measurement behind it. No code changes. It would
have touched `BatmanEngine::note_echo`, `echo_direct_ogm` and `echo_ratio`
(`libs/batman/src/engine.rs`) and the `!features.rx_ogm` arm of
`CentralRouter::handle_batman_frame` (`libs/wayfinder/src/lib.rs`). No wire
change either way: `OgmEcho` (0x0e) already exists.

## 1. Motivation

Design 41 scales a path's TQ by the square root of the share of our last 16
OGMs its neighbour echoed (`effective_tq`). It applies on an open mesh only,
because an authenticated mesh sends no `OgmEcho` and counts none: all three
functions above return early while proof is required (design 41 §9.2, option
B, accepted). Option A, sending and counting echoes there too so both meshes
rank by one rule, was split out as `wf-231`, which asked for four things before
any code:

1. what mixed versions cost, since an old member sends no echo;
2. how the echo is kept behind authentication;
3. whether table exhaustion reaches the authenticated mesh;
4. a measurement on an authenticated mesh beside design 41's open-mesh ones.

Design 41 measured nothing with auth on. This doc measures A, finds that it
costs delivery, and recommends not building it.

## 2. The prototype

`agent/routing/echo-auth-prototype` at `a430d08c` (`main` at `6e0c9223` plus
two commits, not for merge; the second adds arm 3 and the open-mesh control). An environment variable, `PROTO231`, read once per
process, picks the arm, so one `wayfinder_py` build serves all three:

| arm | what it does |
|---|---|
| 0 | `main`: no echo sent or counted on an authenticated mesh |
| 1 | A: `echo_direct_ogm`, `note_echo` and `echo_ratio` behave as on an open mesh. Link symmetry stays off (`hears_us` still returns true when proof is required), so only the rank changes |
| 2 | A on a mixed mesh: every node whose last MAC byte is odd sends no echo (an old build), but all nodes count |
| 3 | the term off: echoes are sent and counted as on `main`, but `echo_ratio` is always `None`, so they never scale the rank. Used only for the open-mesh control |

With `OPEN=1` the harness runs the same fields with authentication off (no
mesh root, so no credentials and no next-hop proof).

The harness is `libs/wayfinder-test/prototype/measure76/` on that branch,
with the commands in its README. It runs `failing_fields.py`'s `run_one`:
`delivery_rank_shadow.py`'s signed random fields, one radio named as captured
but behaving honestly (the `honest` arm), delivery tracking off, flows from
`STREAM_START_S`, to 240 s. `early` is 25 to 89 s, `late` 89 to 239 s
(`compromised_sweep.MEASURE_FROM_S`/`MEASURE_TO_S`). Every radio sits on one
shared segment (`randomise.Field.build_simulation`'s `shared_lan`), the
channel these fields have always used.

## 3. Measurements

Seeds 0 to 23, `--mac-offset 0`. Changes are arm minus arm 0 in points,
paired by seed, with a 95% bootstrap interval over the 24 fields. `wayfinder_py`
was rebuilt from the prototype before the runs (`uv sync --reinstall-package
wayfinder-py`), and arms 0 and 1 already differ on seed 0, so the build was not
stale.

**`timing="arrival"`:**

| arm | delivered early | change | late | change | sends per packet | looped |
|---|---|---|---|---|---|---|
| 0 (`main`) | 0.862 | | 0.861 | | 2.20 | 0.00% |
| 1 (A) | 0.844 | −1.8 [−2.9, −0.8] | 0.855 | −0.6 [−1.4, +0.2] | 2.32 | 0.1% |
| 2 (A, half old) | 0.846 | −1.6 [−2.7, −0.6] | 0.851 | −1.0 [−1.9, −0.3] | 2.32 | 0.1% |

**`timing="tick"`:**

| arm | delivered early | change | late | change | sends per packet | looped |
|---|---|---|---|---|---|---|
| 0 (`main`) | 0.855 | | 0.854 | | 2.10 | 0.00% |
| 1 (A) | 0.835 | −2.0 [−3.2, −0.9] | 0.837 | −1.7 [−2.8, −0.8] | 2.20 | 0.1% |

A delivers more on 8 of 24 fields early under arrival timing and on 4 of 24
under tick. The worst fields lose 6 to 10 points (seeds 0, 1, 4 and 9).

**The open-mesh control** (`OPEN=1`): the same 24 fields with authentication
off, where `main` already applies the term. Changes are the term on (arm 0,
`main`) minus the term off (arm 3), so a positive number means the term helps:

| timing | delivered early, on / off | change | late, on / off | change | sends per packet, on / off |
|---|---|---|---|---|---|
| arrival | 0.874 / 0.862 | +1.2 [+0.3, +2.2] | 0.872 / 0.858 | +1.3 [+0.5, +2.3] | 2.33 / 2.17 |
| tick | 0.872 / 0.854 | +1.8 [+0.5, +3.2] | 0.871 / 0.855 | +1.6 [+0.6, +2.8] | 2.24 / 2.04 |

The term off delivers more on 7 of 24 fields early under both timings. On an
open mesh the term moves flows onto longer paths too (7 to 10% more sends), and
there that pays.

**What this answers.**

- **Question 4.** On a signed mesh A costs 1.6 to 2.0 points early under both
  timings, and up to 1.7 late. On the same fields with authentication off the
  term gains 1.2 to 1.8 points early and 1.3 to 1.6 late, every interval above
  zero. So the sign of the term's effect turns on whether the mesh is signed,
  and the open-mesh term `main` runs today is not what costs here. Design 41
  §9.1's +3.7 is a different scenario (the reroute sweep, no contention) and
  is not the comparison. In both cases the term moves flows onto longer paths.
- **Question 1.** A mesh where half the nodes send no echo costs about what
  A costs alone (arm 2 against arm 1: −1.6 against −1.8 early, −1.0 against
  −0.6 late). Mixed versions are not where A's cost comes from.

**Not traced:** why the term helps an open mesh and hurts a signed one on the
same fields. One
reading, not tested: on a signed mesh next-hop proof (design 36) already drops
a neighbour that does not deliver, so a lossy first hop that keeps its proof is
one whose data gets across, and discounting it again sends traffic the long
way. A trace would compare, per packet, the first hop arm 0 and arm 1 chose and
whether each delivered, on both meshes.

## 4. What A would also have needed

Not prototyped, since §3 decides against A. Recorded so a later attempt does
not start from nothing.

- **Question 2, the echo before authentication.** On a link with `rx_ogm`
  off, `ogm_echo` runs before `authenticate_inbound`. Under A an outsider's
  unsigned OGM there would draw one member frame per outsider frame. The fix
  would be not to echo on such a link while proof is required: the sender then
  has no evidence from us there and ranks us as today (`echo_ratio` is `None`
  without an entry). Verifying first would cost an Ed25519 verification per
  OGM on a link that otherwise discards them.
- **Question 3, table exhaustion.** `note_echo` makes a `LinkSymmetry` entry
  for any `frame.src`. On an authenticated mesh A should create one only for a
  neighbour that some verified OGM's path runs through, which needs a signed
  OGM from a member and so closes the made-up-MAC flood. A forged echo under a
  member's MAC could still raise that member's ratio, at most to 1, which is
  today's rank (design 41 §6).

## 5. Alternatives considered

- **A as `wf-231` asked**, measured in §3. Costs delivery.
- **A with a weaker term** (a cube root, or a floor on the scale). Not
  measured. Without knowing why the term costs on a signed mesh, there is no
  reason to expect a weaker one to gain, rather than cost less.
- **Trace first, decide later.** A task bean to trace §3's cost before
  deciding. The decision does not wait on it: whatever the trace finds, A as
  built costs delivery, and a change that made it pay would be a new design.

## 6. Decisions for Ben

**Recommended: keep design 41 §9.2's option B. Do not send or count `OgmEcho`
on an authenticated mesh, and scrap `wf-231`.** §3: on 24 signed fields A
delivers 1.6 to 2.0 points less early under both timings, with about 5% more
sends per packet, and mixed versions do not change that. B costs nothing, on
the wire or in ranking.

The alternative is to trace §3's cost first (§5). Not recommended, because
the trace cannot make A as built pay, and a variant that did would need its
own design and measurement anyway.
