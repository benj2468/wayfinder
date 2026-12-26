# Design: rank a path by how much of what we send its neighbour hears

**Status:** Implemented, with every recommendation in §9 (accepted in wf-208,
2026-12-20), except the cold start: a neighbour's first echo counts only
itself, which departs from §3.2 as accepted (wf-w1f1, §11). Fixes #227. §11 has the measurements on the shipped code.

**Scope:** path ranking in `BatmanEngine` (`libs/batman/src/engine.rs`,
`effective_tq`) and the per-neighbour echo evidence it reads
(`libs/batman/src/symmetry.rs`), on an **open mesh**. No new packet type, no
new field, and no change to path ageing, Trickle or the proof and
link-symmetry filters. What a node *advertises* changes (§3.3). An
authenticated mesh ranks as today; sending `OgmEcho` there so the term applies
too is #231 (§9.2).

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
  `LinkQualityTable::best_interface_among` in `libs/wayfinder`, by liveness,
  speed and signal (design 52), and stays so (§5, *multi-interface neighbours*).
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
- **The first echo on an interface is not special.** It sets bit `k` only, so
  a new neighbour starts near 1/16 of a full window and climbs with each
  echo. As accepted, it also set every *older* bit, so that a new neighbour
  started at 1. That ranked a weak link, heard once by luck, as a clean one
  for a whole window, and wf-w1f1 removed it (§11).
- **Verification** (design 30) is `held` and any bit set inside the ring's
  current window. Every set bit is a real echo, so that is true exactly when the
  latest real echo is still in the window, which is today's test. `seqno` is
  no longer needed.
- **The sweep re-aligns a lapsed entry.** `count - at` is a wrapping `u16`.
  An entry nobody echoes for 65,536 emissions on that interface would read a
  shift near zero, its old bits would come back as current, and a neighbour
  silent for about 36 hours (at `i_max` 2 s) would be **verified again**, with
  no echo: the black hole design 30 closed. Today's test compares a `u32`
  seqno with the ring's contents and cannot alias. So `purge_stale` walks the
  table, and for every interface whose shift `count - at` is 16 or more it
  sets `bits = 0` and `at = count`. That is what an echo-time shift would have
  done, so it changes no reading; it only keeps the shift short. Between two
  sweeps an interface emits a handful of times, far from 65,536, so no shift
  the engine reads can wrap. This is the same precondition as
  `STAMP_AGE_CEILING_MS`: it holds because every shell calls `purge_stale` on
  its periodic tick, and a test pins it (§10, test 6).
- **A neighbour that lapses and comes back keeps its history.** The sweep
  above leaves `held` set. A neighbour unheard for a whole window returns at 1/16 and
  climbs 1/16 per echoed emission, so a clean return ranks at a scale of 0.5
  after 4 emissions and 0.87 after 12 (§5).

### 3.3 The ratio and the rank

On an open mesh (proof not required), for neighbour `n` and interface `i`
with a non-empty ring, not exempt, and `held`:

- the window is the ring's length, at most 16;
- **the newest emission counts only once echoed**, so a reply still in flight
  is not read as a loss. Otherwise every emission would dip the ratio by 1/16
  until its echo arrived, and selection would flip on that;
- `r(n, i) = echoed / window`.

`r(n)` is the best of `r(n, i)` over interfaces, and `None` when `n` has no
entry, no interface qualifies, or proof is required. `None` means "unknown",
not "bad", as with `normalize_quality`.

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
§8 has the alternatives. It is computed as `s = isqrt((echoed << 16) /
window)`, a value in 0..=256, then `(last_tq * s) >> 8`, with `isqrt` the
integer square root by Newton's method on a `u32`. That is what the prototype
measured in §4 (with a linear search for the root, which gives the same
values). A lookup table is not used: the window length varies from 1 to 16
while the ring fills, so it would need one row per length, 136 entries, for a
saving of a few cycles per ranked path.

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
design changes only the last element. Neither reads the other's state, but
their effects are not independent, and the order they land in matters.

This term lowers a live path whose neighbour misses our OGMs. It leaves a
**frozen** path's `last_tq` alone whenever that path's neighbour still echoes
us. That is the looping path of design 34 §5: the neighbour is alive and hears
us, but it now routes the destination back through us, so its re-floods name
us as `PrevSender` and never refresh our path through it. On `main` such a
path loses as soon as a live path's fresh TQ overtakes it. Under this term
alone the live path is scaled down and rarely overtakes, so frozen paths win
more often and loops rise (§4, seeds 103 and 91). Design 34's lateness rule
demotes exactly those paths. So this design is implemented **after** design
34 (§9.1).

## 4. Measurements

A prototype is on `agent/routing/reception-ratio-prototype` (not for merge,
at `b5bae156`). It is §3 except for cold start: it fills all 16 bits when a
neighbour's entry is created, rather than the bits older than the first echo
per interface, and it keeps the old `seqno` beside the bitmap. The lossy-grid
harness (`prototype/late_paths.py`) is there.

The reroute sweep's four builds are commits, each checkable out (not for
merge). All carry #226's sim changes, and
`libs/wayfinder-test/prototype/measure41/` holds the harness (`ab.py`), the
paired bootstrap (`paired.py`), the seed tracer (`trace_seed.py`) and a
README with the exact commands:

| column | branch | commit |
|---|---|---|
| main | `agent/routing/design41-measure` | `a3c73db1` (`main` + #226's sim + harness) |
| 41 | `agent/routing/design41-measure` | `7f3c7cbb` (the above + `b5bae156`'s engine change) |
| 34 | `agent/routing/design41-measure-34` | `6f671716` (`a3c73db1` + design 34's selection) |
| 34+41 | `agent/routing/design41-measure` | `26036c68` (`7f3c7cbb` + design 34's selection) |

`paired.py` over the four builds' outputs reproduces every figure below, and
the 34+41 build, rebuilt from `26036c68`, gives identical rows for seeds 0
and 1.

**Every figure here is from an open mesh.** The prototype applies the term
only while proof is not required, and `note_echo` ignores echoes on an
authenticated mesh (`engine.rs`, `note_echo`). Nothing of §9.2's option A has
been measured, which is one reason it is not recommended for the first PR.

Design 34's prototype is `agent/routing/frozen-tq-prototype` at `bb2f8ee3`,
run in mode 1006 (`PROTO166=1006`), which is design 34's rule. Its selection
change applies cleanly on top of this prototype; the **34** and **34+41**
columns are design 34 alone, and both.

### The reroute sweep

`reroute_sweep.run_failure` with adverts only (no keep-alive), at `RANGES`,
seeds 0–199, of which 197 have a flow. `main` (`4d2cc2f`) picks each seed's
flow, and the other builds stream the same pair (`ab.py --picks`),
so every comparison is paired by seed. The loss causes are #226's per-packet
trace (`Failure.lost_before`, `agent/ml/trace-flow-loss` at `c8c9df97`, sim
code only), so "marginal link" is the measure #227 is defined by.

A run is deterministic for a given seed and build: seed 0 run twice gives the
same packets. Repeating a run adds nothing, so the sample is the seeds. Each
interval is a 95% paired bootstrap over them (10,000 resamples).

| seeds 0–199 (197 flows) | main | 41 | 34 | 34+41 |
|---|---|---|---|---|
| mean delivery, 30–40 s (before the failure) | 0.837 | 0.874 | 0.845 | 0.878 |
| change against main, 95% interval | | +0.037 [+0.014, +0.060] | +0.008 [−0.001, +0.019] | +0.042 [+0.021, +0.061] |
| seeds up / down by 0.05 or more | | 83 / 31 | 25 / 16 | 78 / 27 |
| flows under 0.9 before the failure | 103 | 73 | 103 | 73 |
| mean delivery, 40–100 s (from the failure) | 0.617 | 0.685 | 0.689 | 0.735 |
| change against main, 95% interval | | +0.068 [+0.048, +0.088] | +0.072 [+0.058, +0.087] | +0.118 [+0.099, +0.138] |
| outcome `rerouted` | 84 | 116 | 87 | 118 |
| outcome `unhealthy` | 94 | 64 | 94 | 67 |
| reroutes that held 0.9 after | 31 | 62 | 30 | 54 |
| packets lost before the failure | 1,610 | 1,246 | 1,528 | 1,198 |
| … on a marginal link | 1,023 | 560 | 1,013 | 607 |
| … to fading on a strong link | 498 | 522 | 509 | 540 |
| … in a loop (seeds) | 89 (5) | 162 (9) | 6 (2) | 50 (6) |
| … dropped at a relay | 0 | 2 | 0 | 1 |

On seeds 0–39 (39 flows), the population #166's trace used:

| seeds 0–39 (39 flows) | main | 41 | 34 | 34+41 |
|---|---|---|---|---|
| mean delivery before the failure | 0.851 | 0.891 | 0.848 | 0.893 |
| change against main, 95% interval | | +0.041 [+0.005, +0.080] | −0.003 [−0.022, +0.016] | +0.043 [+0.016, +0.073] |
| packets lost before the failure | 291 | 212 | 296 | 208 |
| … on a marginal link | 140 | 90 | 191 | 67 |
| … in a loop | 46 | 4 | 4 | 12 |

(#166's comment counts 134 of 259 over the 23 flows under 0.9. These rows
count all 39 flows, as `reroute_sweep.py`'s docstring on #226 does.)

What the numbers say:

- **#227's measure falls by 45%.** Losses on marginal links go from 1,023 to
  560 over 197 seeds. Design 34 alone leaves them at 1,013, so this is the
  term's doing.
- **The before-failure gain is real but small**: +0.037, with an interval
  clear of zero over 197 paired seeds. Seeds 0–39 gave +0.041 with an interval
  that nearly touched zero, which is why it needed the larger sample.
- **Fading losses rise a little** (498 to 522). Routes move off marginal direct
  hops onto more hops, each strong, each fading a little. That is the cost of
  a longer route, and smaller than the marginal loss it replaces.
- **Loops rise under the term alone**, from 89 packets on 5 seeds to 162 on 9,
  and four seeds lose most of their flow to one. Seeds 103 and 91 were traced,
  and both are §3.4's frozen path:
  - **Seed 103** (0.80 → 0.00). n6 holds a path to n14 via n9 at TQ 180, last
    refreshed at seqno 14. n9 meanwhile routes to n14 via n6, so n6 never
    hears a refresh of that path. n9 echoes every n6 OGM, so the frozen path
    keeps its full 180, while n6's live direct path (176–184 as heard) is
    scaled below it. n6 ↔ n9 loops from 16 s to past the failure.
  - **Seed 91** (0.96 → 0.28). The same at n0: a frozen path via n1 (TQ 174,
    seqno 22) beats a live direct path heard at 167–173, and n0 ↔ n1 loops
    from 34 s.

  With design 34 beside it, the loops fall to 50 packets on 6 seeds. Seed 103
  is clean, seed 91 drops from 32 looped packets to 10. Design 34 alone has 6
  on 2. The residual is the time before design 34's rule demotes a path (1.5
  of its intervals late and two numbers behind), during which the term makes
  the frozen path likelier to win. This is the measured reason for §9.1's
  order.
- **With design 34 landed first**, the term's own effect is 34+41 against 34:
  before-failure delivery +0.034 [+0.013, +0.052], 76 seeds up and 29 down.

The five seeds of 0–39 that the term alone made worse by 0.05 or more:

| seed | main | 41 | 34+41 | what happened under 41 |
|---|---|---|---|---|
| 20 | 0.78 | 0.62 | 0.84 | a frozen-path loop (4 packets) and more fading. Gone with design 34. |
| 7 | 0.84 | 0.70 | 0.86 | the four-slot path table, traced below. |
| 25 | 0.62 | 0.48 | 0.58 | marginal-link losses 14 → 25. Not traced further. |
| 3 | 0.98 | 0.86 | 0.86 | fading losses 1 → 7 on a longer route. Not traced further. |
| 32 | 0.98 | 0.92 | 0.92 | fading losses 1 → 4 on a longer route. Not traced further. |

**Seed 7** was traced. n7 streams to n8. An originator record holds four
paths and a full one admits no new path. Under the prototype, n7's four slots
fill by 5 s with paths via n8 (direct, noiseless delivery 0.52–0.87), n14, n15
and n10, and the clean path via n12 (0.99, then 1.0) is never admitted,
although n12 holds n8 at TQ 176–233. n7 sends direct and loses all 15 packets
on that link. On `main` the slots happen to fill with n8, n12, n14 and n4, and
n7 forwards via n12. The term did not prefer the worse path; it changed the
run's timing, and the slot race went the other way. That is a pre-existing
limit on what any ranking term can fix, filed as #230.

Seeds 3 and 32 are the expected cost of the fading bullet above. Seed 25 is
the one regression whose cause is not known.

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

**Before-failure delivery on the lossy grid did not move** (0.791 to 0.798),
and that is the goal metric. That is what the design predicts on this
topology. The grid is regular, 450 m between rows and columns, so every
candidate route is built from the same few hop lengths, and the lossy radio
(a shallow delivery waterfall, `late_paths.py`'s steepness argument) loses
frames on every hop of those lengths rather than on one marginal hop with a
clean way around it. The term reorders paths only where their first hops differ in loss.
Here they barely do, so the stream loses what the radio loses whichever route
it takes. The reroute sweep's random fields are where marginal hops beside
clean ones occur, and that is where §4's gain is. This was not traced per
packet: the grid harness predates #226's trace.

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
  seed set.

## 5. Correctness and edge cases

- **A clean link** echoes every emission, so `r = 1`, `sqrt = 1`, and the rank
  is `last_tq` exactly (`(t * 256) >> 8 = t`).
- **A new neighbour** starts at the one echo heard (§3.2) and climbs. One
  with no entry has never echoed, so on an open mesh it is not selectable
  anyway (design 30). On an authenticated mesh the term does not apply
  (§9.2).
- **A neighbour that lapses and comes back** keeps its history (§3.2): it
  returns at 1/16 and climbs 1/16 per echoed emission. So does a brand-new
  one, since wf-w1f1 (§11). Starting either at 1 would read a link that
  echoes less than once in 16 emissions as clean every time it scraped
  through, and the worst links would rank best. The cost is recovery time. A clean return reaches a scale of 0.5
  after 4 emissions and 0.87 after 12, which is 8 s and 24 s at `i_max` 2 s,
  and one to three minutes at a LoRa `i_max` of 16 s. A returning neighbour is
  usually a topology change that resets Trickle to `i_min`, so the emissions
  come faster than that. It is never unroutable meanwhile: when its paths are
  the only ones, they are still selected.
- **A reply in flight** does not count as a loss (§3.3).
- **A multi-homed originator** does not matter: the counter is ours, per
  interface of ours, and every one of our emissions on that interface is one
  slot (§3.1). A suppressed emission takes no slot, as today
  (`LinkSymmetry::noted`).
- **A multi-interface neighbour.** `r(n)` is the best interface's ratio. Data
  to `n` goes out the interface `best_interface_among` picks (design 52), which can be
  a different one. On an open mesh egress already prefers the
  verified interfaces. A lossy interface with a strong signal beside a clean
  one is then still chosen for data; that is an egress question, not a
  ranking one, and it is out of scope here.
- **A neighbour that hears us but does not re-flood or echo** reads as lossy.
  On an open mesh every direct copy is either re-flooded or answered
  (`echo_direct_ogm`). The exceptions are a copy whose originator record is
  under seqno correction (`SeqnoAdmission::Watching`), and a neighbour running
  a build before design 30, which is not verified and so not selectable. On an
  authenticated mesh the term does not apply (§9.2).
- **What the ratio measures on a fragmenting link.** The forward leg is a
  whole OGM and the return leg is a re-flood (a whole OGM) or a 12-byte
  `OgmEcho`. On a medium that fragments, a frame is lost if any fragment is.
  So the ratio is the delivery of an OGM-sized frame, not of a data frame of
  any size. Worked through for BLE legacy advertising, 18 frame bytes per
  fragment (`FRAG_PAYLOAD_LEGACY`): an open-mesh OGM with its 14-byte link
  header is at least 38 bytes, three fragments, and an echo 26 bytes, two. At
  0.9 per fragment each way, the OGM gets across with 0.73 and the echo with
  0.81, a round trip of 0.59 and a scale of 0.77. A UDP link losing one frame
  in ten has a scale of 0.9. So at equal per-fragment loss the BLE hop ranks
  below the UDP one, by its fragment count. That is the intended direction:
  data over that hop fragments too, and an IP packet is usually larger than an
  open-mesh OGM (a 100-byte one is seven fragments, 0.48 across), so an
  OGM-sized frame **understates** the loss of most data there rather than
  overstating it. A medium that carries an OGM in one frame (LoRa at 250
  bytes per fragment, BLE extended advertising, 802.15.4 for an open-mesh
  OGM) is measured per frame, as UDP is.
- **Contention.** Every neighbour on a shared segment answers the same
  emission at about the same time: up to N−1 re-floods or echoes (design 30
  §3.3). Where those collide, every ratio on the segment falls together, by
  more than the data path's loss, since data frames are not sent in such
  bursts. That marks a crowded medium down against an uncrowded one, which is
  partly right (it is crowded) and partly an artefact of the measurement.
  **§4 cannot show it**: the reroute sweep's channel is uncontended
  (`reroute_sweep.py`'s method note), and so is the lossy grid's. What would
  show it is `sim/scenarios/crowded_lora.py`, which models a shared LoRa
  segment, with the term on and off; or, for Ben, a HIL run on a few boards
  on one LoRa channel. The implementation PR runs `crowded_lora` and quotes
  it. If replies collide enough to move the ranking there, jittering the echo
  is the fix to consider, which is not part of this design.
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
- **Loops.** A smaller advertised TQ cannot make a loop by itself: design 29's
  clamp and `PrevSender` still decide what is re-flooded and through whom. But
  the term makes an existing frozen path win more often, and a frozen path is
  how loops form here (§3.4). Alone it raised looped packets in §4 from 89 to
  162. With design 34 it is 50. Hence the order in §9.1.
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
- **Filling the evidence table.** `note_echo` makes a `LinkSymmetry` entry
  for any `frame.src`, and a full table displaces only a lapsed entry. Forged
  echoes under made-up MACs can fill it, and a real neighbour that arrives
  after that has no entry and reads `None`, which is today's rank. That is
  design 30's exposure already (it is the same table, and an entry is also
  what verification needs); this design adds no new way in, and what it
  degrades to is the rank every path has today.
- **No new frames on an authenticated mesh.** The term applies on an open mesh
  only (§9.2), where echoes are already sent and counted. An authenticated
  node sends and counts nothing new, so an outsider gains no new reply from a
  member. Option A would change that (§9.2, #231).

## 7. Footprint and observability

- **State.** `Evidence` swaps `seqno: [u32; IFS]` (4 bytes per interface) for
  `bits: [u16; IFS]` and `at: [u16; IFS]` (4 bytes per interface): no change
  per neighbour. The wrap guard (§3.2) costs no state: it is the existing
  sweep, which now also walks the evidence table, `N × IFS` comparisons per
  `purge_stale` (64 × 8 on the host profile, 16 × 2 on a board). `LinkSymmetry` gains `count: [u16; IFS]`: 16 bytes on the host
  profile, 4 on a two-interface board. `capacity_tests.rs` gains that much; the
  implementation quotes the WL55 image before and after (`just build-wl55jc`,
  `just stack-budget`), per #72 and #75.
- **Code.** One integer square root per ranked path (Newton's method, §3.3),
  a popcount, two shifts. `just bench-alloc` and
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
§4 is the evidence, all of it open-mesh: on the reroute sweep's 197 paired
seeds, losses on marginal links (#227's measure) fall from 1,023 to 560, and
before-failure delivery rises by 0.037 (95% interval +0.014 to +0.060), by
0.034 with design 34 already in. On the lossy grid next-hop changes fall by
21%, with no change on the clean one.

The alternatives are the unrooted ratio (harsher on symmetric lossy links,
§8), and a local-only term (§8).

**Design 34 lands first, and this term after it.** Alone, the term makes a
frozen path win more often and raised looped packets on the sweep from 89 to
162, with four seeds losing most of their flow (§3.4, §4). With design 34 in,
loops are 50 packets and the term's gain holds. So the implementation PR for
this design is opened once design 34's is merged, and it re-runs §4's sweep
against that `main`.

This term also catches much of the dead-relay case (§4), but it does so
through the rank, gradually, so it depends on how far the dead path's TQ
leads: a dead path far ahead of the live one keeps winning until enough
emissions have gone unechoed. Design 34's rule does not depend on that margin,
and leaves 0 returns to the dead relay on the clean grid against this term's
22. That is a second reason to keep both.

### 9.2 Authenticated meshes

An authenticated mesh sends no `OgmEcho` (`echo_direct_ogm` returns when proof
is required), because next-hop proof already shows a round trip, and
`note_echo` returns before counting anything when proof is required, re-floods
included. So nothing is counted there today, and §4 measured nothing there.

Options:

- **A. Send and count `OgmEcho` on authenticated meshes too**, so both meshes
  rank by one rule. Three things would have to be settled first, and none has
  been measured:
  - **Mixed versions.** An old authenticated member sends no echo in any of
    design 30 §3.3's no-re-flood cases. Once `held` from one re-flood, each of
    those reads as a loss, down to a scale of 0.25 on a clean link, for as
    long as the member stays on the old build. Whether that is acceptable
    depends on how often a member is in those cases, which needs a
    mixed-version run.
  - **The echo has to follow authentication.** On the normal receive path
    `authenticate_inbound` runs first (`libs/wayfinder/src/lib.rs`, the
    verdict match), so a rejected OGM is not echoed. But on a link with
    `rx_ogm` off, the echo is built before authentication (the
    `!features.rx_ogm` arm). Under A an outsider's unsigned OGM there would
    draw one member frame per outsider frame, which is new on an
    authenticated mesh. A must verify before echoing there, or not echo on
    such links.
  - **Table exhaustion** (§6) would reach the authenticated mesh too.
- **B. Apply the term on open meshes only**, and leave the authenticated mesh
  as today.

**Recommended: B for the first implementation; A as its own issue, #231**,
which carries the three questions above and asks for an authenticated-mesh
measurement before any code. B is what §4 measured. It changes nothing on an
authenticated mesh, on the wire or in ranking, so it has no mixed-version or
authentication question to answer.

### 9.3 The lapse rule

**Recommended: a neighbour that lapses keeps its history** (§3.2, §5), so a
link echoing less than once per window cannot reset itself to clean. The
alternative is a reset on lapse, which recovers a returning clean neighbour
faster and lets the worst links look best.

## 10. Implementation

Tests first.

In `libs/batman/src/symmetry_tests.rs`:

1. A neighbour that echoes every emission has ratio 16/16.
2. One that echoes every other emission over a full window has 8/16.
3. The newest emission, not yet echoed, does not count; once echoed it does.
4. The first echo on an interface counts only itself (changed by wf-w1f1; as
   accepted, it counted the older emissions as heard too); verification lapses on the same emission it does today
   (design 30's existing tests stay green unchanged).
5. Alignment: an echo after emissions with no echo shifts the old bits out,
   including a shift of 16 or more; the per-interface counter wraps.
6. The wrap guard: a neighbour echoes, then nothing for 65,536 emissions on
   that interface with `purge_stale` run between them. It is not verified and
   its ratio does not come back. The same with no sweep reads verified again,
   so the test pins that the guard is what prevents it (as
   `the_ceiling_needs_purge_to_run_before_the_half_range` does for stamps).
7. Lapse and return: a neighbour misses 16 emissions, then echoes every one.
   Its ratio reads k/16 after k echoes, not 16/16, and it stays verified from
   the first.
8. An echo of a number no longer in the window changes nothing.
9. Best interface: a neighbour clean on one interface and lossy on another
   reads as clean.

In `libs/batman/src/engine_tests.rs`:

10. Two paths to one originator with equal `last_tq`: the one through a
   neighbour echoing 4 of 16 loses to the one through a clean neighbour, and
   keeps losing while its OGMs stop arriving (the #227 shape: frozen TQ,
   falling ratio).
11. A clean neighbour's path ranks at exactly `last_tq`.
12. A lossy path that is the only one is still selected.
13. The re-flood advertises the scaled TQ; `max_tq` reports it.
14. Keep-alive zeroing still wins over the ratio.
15. (§9.2 B) On an authenticated engine, a neighbour missing most emissions
    ranks at exactly `last_tq`, and no `OgmEcho` is sent.
16. Design 34's lateness still wins over the ratio: a frozen path through a
    clean neighbour, late by design 34's rule, loses to a live path through a
    lossy one (seed 103's shape).

In `libs/wayfinder-test`: a three-node `TestRouter` scenario, A–B lossy direct
and A–C–B clean, where A forwards to B via C once the window has filled.

Then rerun `measure41/ab.py` with #226's `lost_before` on seeds 0–199 against
the `main` that has design 34, and quote the figures beside §4's 34+41 column;
run `sim/scenarios/crowded_lora.py` with the term on and off (§5,
contention).

Files:

- `libs/batman/src/symmetry.rs`: `Evidence`, `count`, `echo`, `echo_ratio`,
  `echoed_mask` from the bitmap.
- `libs/batman/src/engine.rs`: `effective_tq`, `refresh_selection`'s
  `max_tq`. Under §9.2's option B, `note_echo` and `echo_direct_ogm` do not
  change.
- `libs/batman/src/capacity_tests.rs`: the size ceiling.
- `libs/wayfinder/src/lib.rs`: the `echo_ratio` accessor.
- `libs/batman/CLAUDE.md`: step 3 of OGM processing, and the link-symmetry
  paragraph.
- This doc: move to `implemented/`.

## 11. Measured on the shipped code

`main` is `0084d01a`; **34** adds design 34; **34+41** adds this design on top.
Changes are against `main`, paired by seed, with 95% bootstrap intervals over
fields. Open mesh throughout. The
tables down to "After wf-w1f1" are from the code as first built, whose first echo
filled every older bit; that section has the figures for the code as it is.

**The reroute sweep**, seeds 0–199 (197 flows, picked by `main`), adverts only.
§4's figures are from an older `main` and another draw of the simulator's
timing, so compare columns here, not across tables:

| | main | 34 | 34+41 |
|---|---|---|---|
| delivered in the 10 s before the failure | 84.2% | 83.9% | 88.0% (+2.1 to +5.5) |
| delivered after it | 61.5% | 67.7% (+4.9 to +7.6) | 73.4% (+9.9 to +13.9) |
| rerouted / held 90% after | 79 / 31 | 89 / 30 | 108 / 56 |
| packets lost before it, on a marginal link | 992 | 1,079 | 656 |
| … to fading on a strong link | 562 | 503 | 507 |
| … in a loop (seeds) | 0 | 0 | 17 (5) |

This design alone, 34+41 against 34: +4.1 (+2.3 to +5.8) before the failure and
+5.7 (+3.8 to +7.6) after it.

**No failure**, 8 random flows on each of 60 fields:

| fields | main | 34 | 34+41 | change |
|---|---|---|---|---|
| default | 83.3% | 83.6% | 84.1% | +0.3 to +1.4 |
| the sweep's | 77.2% | 77.1% | 81.8% | +3.5 to +5.9 |
| lasting fades (design 57) | 76.5% | 76.4% | 77.4% | +0.2 to +1.5 |
| deep (three to seven hops), still | 52.6% | 51.8% | 53.6% | +0.3 to +1.6 |
| deep, movers at 20 m/s | 49.9% | 49.9% | 49.1% | −1.7 to +0.1 |

So it wins back what design 34 costs on still deep fields. On deep fields that
move fast it may lose a little. A hypothesis, not checked: a ratio over 16
emissions describes where a neighbour was, and one that lapsed takes a window
to earn its rank back (§9.3).

**Short loops are more common**, which §5 did not expect once design 34 is in.
Share of reachable pairs looping when sampled (`mobility_sweep.py`, seeds 0–39):

| | main | 34 | 34+41 |
|---|---|---|---|
| default, still / 20 m/s | 0.010% / 0.016% | 0.012% / 0.018% | 0.104% / 0.060% |
| deep, still / 20 m/s | 0.133% / 0.090% | 0.160% / 0.185% | 0.431% / 0.333% |

Packets that loop go from 0.06% to 0.15% on still deep fields and from 0.09% to
0.23% on moving ones, inside the delivery figures above. Three ceilings in
`sim/tests/test_mobility_sweep.py` were raised for this, and wf-l00p has the
traces and two leads.

**Contention (§5)**, `crowded_lora.py`'s field, seeds 0–29 of each, readings
delivered. The closed-form collision ceiling is 3.6 sensors at 60 s and 8.1 at
300 s, so only 300 s with 4 or 8 sensors is within it:

| adverts every | sensors | 34 | 34+41 | change | data frames an hour |
|---|---|---|---|---|---|
| 60 s | 4 | 81.0% | 81.3% | −1.0 to +1.8 | 100, 103 |
| 60 s | 8 | 22.9% | 23.8% | −0.6 to +2.3 | 78, 78 |
| 60 s | 14 | 7.6% | 7.5% | −0.5 to +0.4 | 57, 56 |
| 300 s | 4 | 98.3% | 97.5% | **−1.5 to −0.3** | 118, 165 |
| 300 s | 8 | 94.2% | 92.2% | **−3.3 to −0.9** | 239, 387 |
| 300 s | 14 | 78.3% | 77.3% | −2.1 to +0.2 | 418, 476 |

(An earlier draft quoted losses of up to 8.7 points from medians of three
seeds. Thirty seeds do not show them.) The term does not make nodes send more
adverts or echoes: both counts are within 1% of 34's in every row that has a
hundred or more. Readings take more hops instead, which is what the extra data
frames are. That those frames cost the delivery, on one shared channel, is
likely and not checked (wf-l0ra, closed without a fix).

**Where radios share the air and retry (design 56).** The tables above but the
LoRa one have no contention, and on them a lost frame stays lost. With 6 Mb/s
Wi-Fi radios (`WIFI_6M`, arrival timing), on `main` at `6d88d6e3`, the last
column being this design alone:

| | main | 34 | 34+41 | 34+41 against 34 |
|---|---|---|---|---|
| no failure, 60 default fields | 99.3% | 99.6% | 99.2% | −0.7 to −0.1 |
| no failure, 60 still deep fields | 92.8% | 91.1% | **89.6%** | **−2.6 to −0.5** |
| no failure, 12-node grid, 200 seeds | 94.4% | 92.2% | 90.4% | −4.7 to +1.0 |
| a relay dies, 98 flows: in the 10 s before | 99.5% | 98.6% | 98.4% | −1.6 to +1.4 |
| … after it | 77.9% | 90.3% | 91.8% | −0.2 to +3.1 |

Retries already hide most of a marginal link's losses, so the gain above does
not appear here, and the steady cost of design 34 roughly doubles.

On the grid that is wf-qbii: neighbours that repeat an advert at the same
instant bury each other's echoes. With a first version of its fix, both designs
deliver 99.3% there, against 99.2% for the fix alone. **On the deep fields it is
not.** With that fix in all three, `main` delivers 94.0%, design 34 94.2% and
both designs 92.6%, so this design still costs 1.6 points (−2.2 to −0.9). The
extra losses are on links that deliver 10 to 50% of single frames, which this
term exists to avoid, and the ratio reads far below what a link delivers.
That was wf-w1f1.

### After wf-w1f1

The cause was the cold start. The first echo filled every older bit, so a weak
link heard once by luck ranked as a clean one for a window. Now it counts only
itself (§3.2). Measured with design 61 (the wf-qbii fix) in every column and
paired by seed; the last column is the change this design makes to `main`,
which has design 34. Without contention the middle columns are changes in
points too:

| | `main` | 41, as first built | 41 now | now against `main` |
|---|---|---|---|---|
| **Wi-Fi with retries** | | | | |
| still deep fields, seeds 0–59 | 94.1% | 92.5% | 94.1% | −0.8 to +0.6 |
| still deep fields, fresh seeds 60–119 | 93.7% | 91.6% | 93.2% | −1.1 to +0.1 |
| 12-node grid, 200 seeds | 99.3% | 99.1% | 99.1% | −0.5 to +0.1 |
| default fields | 99.5% | 99.4% | 99.5% | −0.1 to +0.1 |
| a relay dies, 98 flows: before / after | 99.2 / 94.3% | 99.8 / 94.0% | 99.7 / 93.7% | −0.3 to +1.5 / −1.6 to +0.5 |
| **No contention, no retries** | | | | |
| reroute sweep before the failure | | +4.1 | **+5.4** | +3.8 to +7.0 |
| … after it | | +5.7 | **+6.7** | +4.8 to +8.6 |
| deep fields, still | | +1.8 | **+2.9** | +2.2 to +3.6 |
| deep fields, movers at 20 m/s | | −0.8 | −0.9 | −2.0 to +0.2 |
| the sweep's fields, no failure | | +4.7 | **+5.5** | +4.5 to +6.6 |
| lasting fades | | +1.0 | +1.0 | +0.3 to +1.7 |
| **Slow LoRa** (`crowded_lora.py`, 30 seeds) | | | | |
| 300 s, 4 / 8 sensors | 98.3 / 94.2% | 97.5 / 92.2% | 97.8 / 93.3% | −1.0 to −0.1 / −1.7 to −0.1 |
| 300 s, 14 sensors | 78.3% | 77.3% | 77.3% | −2.4 to +0.5 |
| 60 s, 4 / 8 / 14 sensors | 81.0 / 22.9 / 7.6% | 81.3 / 23.8 / 7.5% | 81.7 / 24.3 / 7.9% | −0.9 to +2.3 / +0.1 to +2.7 / −0.2 to +0.8 |

The fresh seeds were read once, after the change was chosen. So on Wi-Fi with
retries this design now neither helps nor measurably hurts, and where a lost
frame stays lost it gains more than before. **It needs design 61**: without it,
the change costs 4.0 points (0.8 to 7.3) on the contended grid.

Loops still grow (seeds 0–39, share of reachable pairs):

| | `main` | 41, as first built | 41 now |
|---|---|---|---|
| default, still / 20 m/s | 0.012% / 0.018% | 0.104% / 0.060% | 0.076% / 0.069% |
| deep, still / 20 m/s | 0.160% / 0.185% | 0.431% / 0.333% | 0.543% / 0.344% |

They are inside the delivery figures above, and the share of working routes
on still deep fields rises from 62.2% to 71.0%. wf-l00p has since cut them to
0.020% / 0.027% and 0.218% / 0.229% (design 47 §11).

**Decision for Ben: merge, or hold for wf-l00p.** §9 was accepted before loops
were known to grow. **Recommended: merge.** What is left against it is up to a
point on a quiet LoRa channel (wf-l0ra), perhaps a point on deep fields that
move fast, the loops, and a new neighbour taking about 16 emissions to rank in
full, one to four minutes at a LoRa `i_max` of 16 s.

**Differences from §10:** one existing test did change.
`lapsed_evidence_with_a_verified_survivor_does_not_reset_trickle` needs a path
whose neighbour echoed once in 16 to stay selected, so its rival now has a low
TQ. Its assertions are the same.
