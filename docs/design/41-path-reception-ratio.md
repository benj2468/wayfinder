# Design: rank a path by how much of what we send its neighbour hears

**Status:** Proposed. Fixes #227. §9 has two decisions for Ben, each with a
recommendation.

**Scope:** path ranking in `BatmanEngine` (`libs/batman/src/engine.rs`,
`effective_tq`) and the per-neighbour echo evidence it reads
(`libs/batman/src/symmetry.rs`). No new packet type, no new field, and no
change to path ageing, Trickle or the proof and link-symmetry filters. What a
node *advertises* changes (§3.3). On an authenticated mesh, §9.2 decides
whether `OgmEcho` is sent there too.

## 1. Motivation

A path's rank has no term for how many frames get across its first hop.

- **TQ** is `min(ogm.tq - 10, local quality)` of the last OGM the path heard.
  Local quality is the EWMA signal strength of the frames that *arrived*
  (`normalize_quality`). A lost frame adds nothing to it. So a link that
  delivers one frame in five, at a fair RSSI, keeps a fair TQ.
- **The interval** a path learns comes from the gaps between the OGMs it hears
  (`blend_interval_ms`, peak-held). Loss stretches it, so a lossy path is
  never overdue and ages out late. Design 34's lateness rule uses the same
  interval, so it does not catch this either (design 34 §5, *a live path that
  is heard rarely*).

The reroute sweep (`sim/scenarios/reroute_sweep.py`, the ml-engineer's comment
on #166, `main` at `4d2cc2f`) shows what it costs. On seed 0, n4 sends to n11
over a direct link with noiseless delivery 0.16–0.22 (TQ 137, interval
5,950 ms) instead of a clean three-hop path via n10 (TQ 117–139, heard every
round). Delivery over 30–40 s is 0.62, and all of the loss is on the direct
hop. Over seeds 0–39, 134 of the 259 packets lost before any failure were lost
on marginal links the route had moved onto.

## 2. Goals and non-goals

Goals:

- A path whose first hop loses most frames ranks below a clean path of
  similar TQ, and this holds while the lossy path is still heard now and then.
- The term counts loss on the hop it belongs to, whatever the originator's
  interface count (§3.1).
- A clean link ranks exactly as today.
- The term crosses hops, as BATMAN's TQ does, so a node two hops behind a
  lossy link sees it too.
- No new wire format. `CentralRouter`'s size grows by at most a few bytes per
  interface (§7).

Non-goals:

- Dead and frozen paths. Design 34 handles those, and this design composes
  with it (§3.4).
- Choosing the egress *interface* toward a neighbour. That is
  `LinkQualityTable::best_interface_for` in `libs/wayfinder`, by signal
  strength, and stays so (§5, *multi-interface neighbours*).
- Hysteresis in selection. There is none by decision (#117).
- Splitting the round trip into its two directions (§8).

## 3. Design

### 3.1 What to count: our own OGMs, echoed

The obvious counter, the originator's OGMs that reach us on a path, cannot be
read. One counter numbers every interface's OGM, and each interface runs its
own Trickle phase (design 34 §3). A path that hears only one of a multi-homed
neighbour's media sees a subsequence of its numbers whose spacing depends on
the other media's schedules, which a receiver does not know. A path seeing one
number in two could be clean on one interface of two, or losing half of
everything.

So count the other direction, where we know exactly what was sent. Design 30
already keeps, per interface, the last `MAX_MISSED_ECHOES` (16) sequence
numbers this node emitted there (`LinkSymmetry::ring`). A neighbour shows it
heard one of them in two ways, both already handled by `note_echo`:

- it re-floods our OGM straight from us (`ttl == EMIT_TTL - 1`), or
- it answers a direct copy it will not re-flood with an `OgmEcho`.

Today `LinkSymmetry` keeps only the latest number each neighbour echoed per
interface, which is enough to say *whether* it hears us. This design keeps
*which* of the 16 it echoed, as a bitmap, and reads the fraction.

The echo ratio is a **round trip**: our OGM has to reach the neighbour, and
its re-flood or echo has to come back. That is what BATMAN-IV's echo count
measures too. §3.3 turns it into a one-way estimate.

### 3.2 State

`Evidence`, per neighbour and per interface of ours, replaces
`seqno: [u32; IFS]` with:

```rust
/// Which of our last 16 emissions on each interface this neighbour echoed:
/// bit k is the emission k before the one counted by `at`.
bits: [u16; IFS],
/// The value of `LinkSymmetry::count[iface]` that `bits` is aligned to.
at: [u16; IFS],
```

and `LinkSymmetry` gains `count: [u16; IFS]`, the wrapping number of emissions
per interface, advanced in `emitted`.

- **On an echo** of an emission still in the ring at position `k` back from
  the newest: shift `bits` left by `count - at` (zero past 16), set bit `k`,
  set `at = count`. Alignment is lazy, so an emission costs nothing per
  neighbour.
- **The first echo on an interface** (its `held` bit not yet set) also sets
  every bit *older* than `k`. Emissions before the neighbour was known count as
  heard, so a new neighbour starts at 1 and earns its ratio from there. Bits
  newer than `k` are not set, so the newest set bit is always a real echo.
- **Verification** (design 30) is `held` and any bit set inside the ring's
  current window. Because of the previous rule, that is true exactly when the
  latest real echo is still in the window, which is today's test. `seqno` is
  no longer needed.

### 3.3 The ratio and the rank

For neighbour `n` and interface `i` with a non-empty ring, not exempt, and
`held`:

- the window is the ring's length, at most 16;
- **the newest emission counts only once echoed**, so a reply still in flight
  is not read as a loss. Otherwise every emission would dip the ratio by 1/16
  until its echo arrived, and selection would flip on that;
- `r(n, i) = echoed / window`.

`r(n)` is the best of `r(n, i)` over interfaces, and `None` when `n` has no
entry or no interface qualifies. `None` means "unknown", not "bad", as with
`normalize_quality`.

`effective_tq(p)`, for a path through `n`, becomes:

```
if keepalive_missed(n)  { 0 }
else match r(n) {
    None        => p.last_tq,
    Some(ratio) => p.last_tq * sqrt(ratio),   // integer, rounded down
}
```

**The square root** turns the round trip into a one-way estimate: on a
symmetric link it is exact. A link delivering 0.9 each way has a round trip of
0.81 and is scaled by 0.9, not 0.81. Seed 0's direct hop (0.16–0.22 each way,
about 0.04 round trip) is scaled by about 0.2, so TQ 137 ranks at about 27.
§8 has the alternatives. It is computed as `isqrt((echoed << 16) / window)`,
a value in 0..=256, then `(last_tq * s) >> 8`. A 17-entry table indexed by
`echoed` for each window length would do as well; the implementation picks.

**It is a read-time overlay**, like the keep-alive zeroing it sits beside: it
never writes `last_tq`, so it follows the ratio as our emissions slide the
window, whether or not the path's own OGMs arrive. That is what catches the
rarely-heard path: its `last_tq` is frozen, but the ratio keeps falling.

**It crosses hops without a wire change.** The re-flood already advertises
`effective_tq` of the path the node forwards on (design 29). So a node behind
a lossy hop receives a TQ that already carries it, and multiplies in its own
hop's ratio, which is BATMAN's per-hop product.

**The reported TQ follows.** `refresh_selection` caches `p.last_tq` as
`max_tq` today. It caches `effective_tq(p)` instead, so the routing table
reports the number selection ranks on (the routing rules: "what the router
reports must be what it does").

### 3.4 Composition with design 34

Design 34 extends the key to `(!keepalive_missed, !late, effective_tq)`. This
design changes only the last element. A lossy path that is also late is
demoted by design 34; one that is merely lossy is demoted here; a clean path
that is late is design 34's alone. Neither reads the other's state.

## 4. Measurements

A prototype is on `agent/routing/reception-ratio-prototype` (not for merge,
at `b5bae156`). It is §3 except for cold start: it fills all 16 bits when a
neighbour's entry is created, rather than the bits older than the first echo
per interface, and it keeps the old `seqno` beside the bitmap. The harnesses
are in `prototype/` there.

### The reroute sweep

`reroute_sweep.run_failure` with adverts only (no keep-alive), seeds 0–39 at
`RANGES`, `main` at `4d2cc2f` against the prototype. The baseline run picks
each seed's flow; the prototype run streams the same pair
(`prototype/ab.py --picks`), so the flows are paired. One run per seed and
build. 39 seeds have a flow.

| | main | prototype |
|---|---|---|
| mean delivery, 30–40 s (before the failure) | 0.851 | 0.891 |
| flows under 0.9 before the failure | 18 | 13 |
| mean delivery, 40–100 s (from the failure) | 0.602 | 0.685 |
| outcome `rerouted` | 18 | 24 |
| outcome `unhealthy` | 16 | 12 |
| outcome `not_restored` | 3 | 2 |
| outcome `direct` | 2 | 1 |

On the 19 seeds measured (rerouted or not restored) under both builds:

| | main | prototype |
|---|---|---|
| median time to reroute | 13.6 s | 10.8 s |
| reroutes that held 0.9 after | 6 | 12 |

The two traced seeds:

- **Seed 0** (the lossy direct hop): 0.62 → 0.98 before the failure.
- **Seed 1** (the n8 ↔ n7 loop, design 34 §5): 0.02 → 0.38. The loop is a
  frozen path, which this design does not target. Why it moved was not
  traced; design 34 is the fix for it.

Per-seed changes are noisy: one run per seed, and a different route changes
the channel's random draws. Of the 39, before-failure delivery fell by 0.05 or
more on five (seeds 3, 7, 20, 25 and 32, by 0.06–0.16) and rose by 0.05 or
more on twelve. The aggregate is the measurement.

### Steady churn on the lossy grid

Design 34's harness (`prototype/late_paths.py`, mode 0), `failover.py`'s 3×4
grid, 10 Hz team→HQ stream, Trickle 200 ms to 2 s, the carrying relay killed
at 60 s, 200 seeds. Columns as in design 34 §4.

| radio | build | before | steady churn | round trips | first 10 s | 30 s | reroute | went back |
|---|---|---|---|---|---|---|---|---|
| clean | main | 0.998 | 42.3 | 18.0 | 0.378 | 0.787 | 7.7 s | 238 |
| clean | prototype | 0.998 | 42.1 | 17.8 | 0.794 | 0.927 | 1.4 s | 22 |
| lossy | main | 0.791 | 54.9 | 21.8 | 0.281 | 0.593 | 16.1 s | 338 |
| lossy | prototype | 0.798 | 43.1 | 15.6 | 0.543 | 0.710 | 10.4 s | 39 |

The lossy main row has 199 seeds (the harness skipped one with no multi-hop
route to kill), the others 200. Latency and reordering did not move (mean
120–124 ms, p99 144–162 ms, under 0.05 reordered packets per run in every row).

Two things here were not the design's aim:

- **Churn falls on the lossy radio**, 54.9 to 43.1 changes per run, and round
  trips 21.8 to 15.6. Today most changes are per-OGM TQ jitter between paths
  of similar TQ (design 34 §4). A lossy path now ranks clearly below a clean
  one, so the two no longer trade places on every OGM. On the clean radio
  nothing changes, as §5 predicts.
- **It catches most of #166's dead relay too.** A dead neighbour stops
  echoing, so its paths lose about a sixteenth of their rank with each of our
  emissions, and our emissions speed up when the topology changes (Trickle
  resets to `i_min`). On the clean radio the reroute is 1.4 s and returns to
  the dead relay fall from 238 to 22, against design 34's 2.2 s and 0 on its
  seed set. The two compose (§3.4), and §9.1 says why both are still
  recommended.

## 5. Correctness and edge cases

- **A clean link** echoes every emission, so `r = 1`, `sqrt = 1`, and the rank
  is `last_tq` exactly (`(t * 256) >> 8 = t`).
- **A new neighbour** starts at 1 (§3.2) and falls as it misses. A neighbour
  with no entry has never echoed, so on an open mesh it is not selectable
  anyway (design 30), and on an authenticated mesh §9.2 applies.
- **A reply in flight** does not count as a loss (§3.3).
- **A multi-homed originator** does not matter: the counter is ours, per
  interface of ours, and every one of our emissions on that interface is one
  slot (§3.1). A suppressed emission takes no slot, as today
  (`LinkSymmetry::noted`).
- **A multi-interface neighbour.** `r(n)` is the best interface's ratio. Data
  to `n` goes out the interface `best_interface_for` picks by signal strength,
  which can be a different one. On an open mesh egress already prefers the
  verified interfaces. A lossy interface with a strong signal beside a clean
  one is then still chosen for data; that is an egress question, not a
  ranking one, and it is out of scope here.
- **A neighbour that hears us but does not re-flood or echo** reads as lossy.
  On an open mesh every direct copy is either re-flooded or answered
  (`echo_direct_ogm`). The exceptions are a copy whose originator record is
  under seqno correction (`SeqnoAdmission::Watching`), and a neighbour running
  a build before design 30, which is not verified and so not selectable. On an
  authenticated mesh no `OgmEcho` is sent today (§9.2).
- **Trickle backoff** changes how fast the window turns over, not what it
  counts. At `i_max` 2 s, 16 emissions are 32 s of history; at a LoRa
  `i_max` of 16 s, about four minutes. A link that degrades is then demoted
  over that time scale, which is the right one for loss and too slow for
  death (design 34's job).
- **Churn.** The ratio moves in steps of 1/16 per emission. Selection is
  re-run on every OGM received and every `purge_stale`, as today. A clean path
  never moves; a lossy one moves in small steps, so a lossy path and a clean
  one of similar TQ swap when the ratio steps, not on every OGM. §4 measures
  it.
- **The cached report** can lag `next_hop` until the next OGM or sweep,
  because the ratio moves with our emissions. That is the lag design 34 §5
  already accepts, for the same reason.
- **Mixed versions.** Nothing new on air (open mesh). An old relay advertises
  `last_tq` with no ratio term, so its paths look as good as today, and a new
  node's look a little worse where a hop is lossy. During a rollout traffic
  leans toward old relays over lossy links, which is today's behaviour, not a
  new failure. A new node behind an old one still applies its own hop's
  ratio.
- **Loops.** A smaller advertised TQ cannot make a loop: design 29's clamp and
  `PrevSender` still decide what is re-flooded and through whom.
- **A route is never taken away.** The term scales a TQ, and a scaled-to-zero
  path is still selected when it is the only one.

## 6. Security

The ratio can only lower a TQ, never raise it above `last_tq`.

- **A forged echo** (an `OgmEcho` is not signed) can raise a neighbour's ratio,
  at most to 1, which is today's rank. Forging one needs a number from our
  window, which is on air anyway.
- **Suppressing echoes** (jamming the neighbour's replies) lowers the ratio of
  that neighbour's paths. An attacker who can jam that link can already make
  it lossy, and this design makes routing avoid it, which is the point.
- **A re-flood counted as an echo** is the neighbour's own OGM traffic: on an
  authenticated mesh it is our signed OGM, so it cannot be fabricated, only
  replayed, and a replay of an old number is outside the window.

## 7. Footprint and observability

- **State.** `Evidence` swaps `seqno: [u32; IFS]` (4 bytes per interface) for
  `bits: [u16; IFS]` and `at: [u16; IFS]` (4 bytes per interface): no change
  per neighbour. `LinkSymmetry` gains `count: [u16; IFS]`: 16 bytes on the host
  profile, 4 on a two-interface board. `capacity_tests.rs` gains that much; the
  implementation quotes the WL55 image before and after (`just build-wl55jc`,
  `just stack-budget`), per #72 and #75.
- **Code.** One integer square root per ranked path (a 17-entry table or a
  short loop), a popcount, two shifts. `just bench-alloc` and
  `just bench-against main` for the receive and forward benches.
- **Metric.** The ratio is a number an operator wants: it says which of a
  node's neighbours are lossy, which no current view shows (the link-quality
  table shows signal, not delivery). The engine exposes
  `echo_ratio(neighbor) -> Option<(echoed, window)>`, and `CentralRouter` a
  matching accessor. Carrying it to the management API and the dashboards is
  out of this lane, and the implementation PR files it (`feat(metrics): …`),
  as #143 was filed for design 30.

## 8. Alternatives considered

- **The originator's reception ratio per path** (BATMAN-IV's receive window).
  Unreadable on a multi-homed originator (§3.1), and it needs a window per
  path rather than per neighbour.
- **The round trip, unrooted.** Squares the loss on a symmetric link: a link
  at 0.9 each way would rank at 0.81. Over several hops that compounds into a
  strong preference for fewer hops that the radio does not justify.
- **Echo over receive, as BATMAN-IV.** Splits the round trip into the forward
  half, which is the one data uses. It needs a receive count of the
  neighbour's own OGMs, which has §3.1's problem. The square root is exact on
  symmetric links and errs toward the geometric mean on asymmetric ones: a link
  at 1.0 forward and 0.5 back ranks at 0.71, and one at 0.5 forward and 1.0
  back also at 0.71.
- **Fold the ratio into `last_tq` when an OGM arrives.** Then a rarely-heard
  path freezes its ratio with its TQ, which is the bug (#227).
- **A local ranking term only, not advertised.** Then a node two hops behind a
  lossy link cannot see it. The design-29 clamp makes advertising free.
- **A longer window.** 32 bits would double `bits` and `at` and give 1/32
  steps. 16 is the window design 30 already keeps, so it costs no ring.
- **Decay TQ with silence.** That is the lateness question, design 34's.

## 9. Decisions for Ben

### 9.1 The term

**Recommended: scale the advertised and ranked TQ by the square root of the
neighbour's echo ratio over our last 16 emissions, best interface, as §3.**
§4 is the evidence: before-failure delivery on the reroute sweep 0.851 →
0.891, reroutes that held 6 → 12 of 19, and on the lossy grid 21% fewer
next-hop changes with no change on the clean one.

The alternatives are the unrooted ratio (harsher on symmetric lossy links,
§8), and a local-only term (§8).

**Design 34 is still recommended beside it.** This term also catches much of
the dead-relay case (§4), but it does so through the rank, gradually, so it
depends on how far the dead path's TQ leads: a dead path far ahead of the
live one keeps winning until enough emissions have gone unechoed. Design 34's
rule does not depend on that margin, and leaves 0 returns to the dead relay on
the clean grid against this term's 22. They read different state and compose
(§3.4). The implementation of whichever lands second measures the two
together on §4's grid and sweep.

### 9.2 Authenticated meshes

An authenticated mesh sends no `OgmEcho` (`echo_direct_ogm` returns when proof
is required), because next-hop proof already shows a round trip. Re-floods of
our OGMs still arrive there, and are counted. But a neighbour that has no
route back to us does not re-flood (design 29), and it would then read as
fully lossy.

Options:

- **A. Send `OgmEcho` on authenticated meshes too.** The packet type already
  exists, so old nodes ignore it (`handle_ogm_echo` only reads it). Costs one
  small frame per direct OGM not re-flooded, which on an open mesh is already
  paid. An unsigned echo can only raise a ratio to today's rank (§6).
- **B. Apply the term on open meshes only** for now, and leave the
  authenticated mesh as today.

**Recommended: A**, in the same PR, so both meshes rank by the same rule.
It is a behaviour change on the wire (new frames on an authenticated mesh), so
it is Ben's.

## 10. Implementation

Tests first.

In `libs/batman/src/symmetry_tests.rs`:

1. A neighbour that echoes every emission has ratio 16/16.
2. One that echoes every other emission over a full window has 8/16.
3. The newest emission, not yet echoed, does not count; once echoed it does.
4. The first echo on an interface counts the older emissions as heard and no
   newer ones; verification lapses on the same emission it does today
   (design 30's existing tests stay green unchanged).
5. Alignment: an echo after emissions with no echo shifts the old bits out,
   including a shift of 16 or more; the per-interface counter wraps.
6. An echo of a number no longer in the window changes nothing.
7. Best interface: a neighbour clean on one interface and lossy on another
   reads as clean.

In `libs/batman/src/engine_tests.rs`:

8. Two paths to one originator with equal `last_tq`: the one through a
   neighbour echoing 4 of 16 loses to the one through a clean neighbour, and
   keeps losing while its OGMs stop arriving (the #227 shape: frozen TQ,
   falling ratio).
9. A clean neighbour's path ranks at exactly `last_tq`.
10. A lossy path that is the only one is still selected.
11. The re-flood advertises the scaled TQ; `max_tq` reports it.
12. Keep-alive zeroing still wins over the ratio.
13. (§9.2 A) An authenticated engine sends `OgmEcho` for a direct OGM it will
    not re-flood, and counts it.

In `libs/wayfinder-test`: a three-node `TestRouter` scenario, A–B lossy direct
and A–C–B clean, where A forwards to B via C once the window has filled.

Then rerun `prototype/ab.py` (or the sweep's `Flow.fate` breakdown from #226,
if merged) on seeds 0–39 and quote the before-failure figures beside §4's.

Files:

- `libs/batman/src/symmetry.rs`: `Evidence`, `count`, `echo`, `echo_ratio`,
  `echoed_mask` from the bitmap.
- `libs/batman/src/engine.rs`: `effective_tq`, `refresh_selection`'s
  `max_tq`, `note_echo` and `echo_direct_ogm` for §9.2.
- `libs/batman/src/capacity_tests.rs`: the size ceiling.
- `libs/wayfinder/src/lib.rs`: the `echo_ratio` accessor.
- `libs/batman/CLAUDE.md`: step 3 of OGM processing, and the link-symmetry
  paragraph.
- This doc: move to `implemented/`.
