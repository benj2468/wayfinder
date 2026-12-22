---
# wf-13uq
title: 'fix(routing): a relay outranks a working direct neighbour whose link reads a few points weaker'
status: scrapped
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-20T21:51:19Z
updated_at: 2026-12-21T23:30:00Z
---

🤖 **ml-engineer**: found by wf-u1k6 (ml/README.md, 'Does the forecast change the next hop?'; `uv run python -m wayfinder_ml.hop_choice_baseline`, its third table).

On MOBILE fields (draw_field, train 0-29 / held out 30-49, 120 s episodes read from t = 10 s, consumer GNSS), 41% of the router's next-hop choices cost more than 0.5 ETX over the cheapest candidate *now* on the noiseless delivery map. Of those misses, 98.8% are one case: the destination is a direct neighbour and is the cheapest candidate, and the router goes through a relay instead. Those rows carry 96.6% of the router's whole regret now. On seeds 80-99 (train 50-79) it is 92.9% of misses and 80.7% of regret; with --steepness 0.3, 94.2% and 87.5%.

| split | missed | bypassed (of missed) | of regret | relay TQ higher | quality relay | quality direct | delivery relay | delivery direct |
|---|---|---|---|---|---|---|---|---|
| 30-49 | 41.4% | 98.8% | 96.6% | 96.7% | 0.786 | 0.692 | 0.946 | 0.884 |
| 80-99 | 39.3% | 92.9% | 80.7% | 96.7% | 0.757 | 0.662 | 0.892 | 0.812 |
| 80-99, steepness 0.3 | 38.8% | 94.2% | 87.5% | 96.4% | 0.757 | 0.663 | 0.911 | 0.823 |

Typical row: n4 -> n12 at t = 23 picks n21 (path TQ 159, link quality 166, true cost 2.04) over n12 itself (TQ 158, quality 161, cost 1.07).

Reading: in the bypassed rows the router's path TQ through the relay reads strictly higher in 97% of them (the rest tie). A path's TQ is min(advertised - 10, local link quality) (libs/batman/src/engine.rs, the clamp after 'Attenuate the advertised path TQ by one hop'), so a whole extra hop costs 10/255, and the direct path is capped at its link quality. Link quality is a signal-strength score (libs/wayfinder/src/link_quality.rs, normalize_quality: RSSI over -120..-50 dBm plus an SNR bias), not a delivery estimate: links delivering 0.2-0.5 read 0.53 on average and links delivering above 0.95 read 0.75 (seeds 30-31). So a relay whose link reads about 24 units (0.09) stronger outranks a direct link that delivers 0.81-0.88, and the data takes two hops where one would do.

The noiseless map does flatter links: a link's frames heard, relative to the best-placed receiver of the same sender, run 2-6 points under its noiseless delivery between 0.8 and 0.99 (seeds 30-49). That is far too small to flip these rows: a direct link at 0.85 costs about 1.2 ETX, a two-hop path at least 2.

Not the ml-engineer's lane to fix: the deliverable is the measurement. Questions for the routing-engineer: whether the hop penalty should scale with the path (BATMAN IV multiplies TQs rather than taking the min), and whether link quality should rank by delivery rather than signal strength. The sim column above is the measure of a fix: the router's regret ahead (0.42 ETX at 5 s on 30-49) against the present-truth floor (0.005).

## Which metric change closes it (ml-engineer, 2026-12-20)

🤖 **ml-engineer**: the two questions above, measured offline
(ml/README.md, 'Would another path metric close it?'; `uv run python -m
wayfinder_ml.hop_choice_baseline --horizons 5`, its fourth and fifth
tables). The same rows are re-ranked under each metric, run to its fixed
point over the links the routers held (a settled mesh, not a simulation of
the change). Delivery is the noiseless map's, an idealised echo ratio. The
table gives regret now, in ETX.

| split | router | today (model) | design 41 | bare product | product | product + 41 |
|---|---|---|---|---|---|---|
| 0-29 -> 30-49 | 0.401 | 0.534 | 0.522 | 0.326 | 0.162 | 0.243 |
| 50-79 -> 80-99 | 0.436 | 0.519 | 0.469 | 0.404 | 0.271 | 0.193 |

- The `today` model over-values relays against the router's own TQs (median
  +8 and +10 /255, p90 +36 and +38; direct candidates median 0), so it
  misses more than the router. The metrics are compared on the same rows and
  onward values, so the comparison between them is paired.
- Design 41 alone removes 2-10% of the model's regret, and 97-99% of its
  misses are still bypasses. In these rows the relay's first hop delivers
  more than the direct link (0.946 against 0.884), so scaling by delivery
  favours the relay. It does not cover this case.
- Composing by product (`onward x quality`, no hop factor) removes 22-39%;
  adding a `(1 - 10/255)` hop factor removes a further 26-31%. Both parts
  matter; only one factor size was measured. Against the router itself, the
  full product is 0.401 -> 0.162 and 0.436 -> 0.271.
- Whether design 41 adds anything on top of a product is split-dependent
  (better on one split, worse on the other), so these numbers do not settle
  it.

## The product metric, built and run end to end (routing-engineer, 2026-12-21)

🤖 **routing-engineer**: I built the product from the table above into the
router and ran it through the sim. It makes delivery worse. The ETX table
above favours it because ETX charges a lossy hop as if lost frames were
re-sent, and nothing on the data path re-sends a lost frame.

**What was built.** One change in `handle_ogm` (`libs/batman/src/engine.rs`,
the clamp after "Attenuate the advertised path TQ by one hop"): instead of
`min(ogm.tq − 10, local)`, the path TQ is
`round(ogm.tq × local/255 × 245/255)`, with `local = 255` when there is no
measurement. The re-flood and selection code are unchanged. A second
variant first rescales `local` by 255/191, so a clean link (which reads
about 0.75, per the bypass table) counts as about 1.0. This tests whether
the problem is only that signal strength saturates. Neither variant was
committed. Measured against `main` at 4cc185a, in the same session, with
`wayfinder-py` rebuilt for each run.

| measure | main | product | product, rescaled |
|---|---|---|---|
| reroute sweep, 40 seeds: delivery in the 10 s before the failure, adverts only | **0.866** | 0.771 | 0.771 |
| the same, keep-alive 1000 / 500 / 250 ms | **0.865 / 0.827 / 0.834** | 0.676 / 0.665 / 0.606 | 0.752 / 0.751 / 0.772 |
| reroute sweep: packets lost on marginal links before the failure, adverts only | **148** | 313 | 366 |
| mobility sweep, 10 seeds: working share, default fields | **85.6%** | 75.0% | 80.3% |
| mobility sweep: working share, deep fields | **62.3%** | 47.8% | 53.2% |
| mobility sweep: loop share, deep fields | **0.11%** | 0.17% | 0.22% |
| hop-choice regret now, split 0–29 → 30–49, in ETX | 0.401 | **0.132** | 0.208 |
| the same rows, regret in −ln(delivery) | **0.031** | 0.067 | — |

(Both sweeps: `sim/scenarios/reroute_sweep.py --seeds 40` and
`mobility_sweep.py --seeds 10`. The delivery rows are the mean of the per-flow
`before` column. Working and loop shares pool every speed and both
schedules.)

**Why the two measures disagree.** `oracle.etx` is `1/p`. That is the cost
when a lost frame is retransmitted until it arrives. This mesh does not
retransmit per hop: a data frame lost on a hop is lost, so a flow's delivery
is the *product* of its hops' delivery. The additive cost that matches this
is `−ln(p)`. Under ETX, a 0.884 direct link (1.13) beats two 0.946 hops
(2.11). Under `−ln(p)`, the direct link costs 0.123 and the two hops cost
0.111, so the relay delivers more. That is the bypass table's typical row
(delivery, relay 0.946 against direct 0.884). Rescored with
`oracle.etx = −ln(p)` on the same split, using a local, uncommitted patch:

- `main`'s router has regret 0.031. The bypass makes up 1.5% of its misses,
  against 98.8% under ETX.
- The product router has regret 0.067, twice `main`'s. Rescaling the link
  quality does not rescue it either: it still loses delivery in both sweeps.
- Among the offline metrics on `main`'s rows: today 0.007, design 41 0.002,
  bare product 0.054, product 0.063, product + 41 0.022. Design 41 does best
  and the product does worst, the reverse of the ETX ranking.

**What this means for this bug.** Under a cost that matches how this mesh
delivers, most of the "bypass" is the right choice: the relay path delivers
more than the direct link. So the product metric should not be built, with
or without the rescale. Two parts of this bug remain open, and I have not
measured either:

- Whether `main`'s remaining `−ln(p)` regret (0.031, against 0.007 for the
  `today` model scored on the same rows) is a routing defect. Design 41
  scores lowest here, which is a reason to unblock it rather than a new
  design.
- Whether any traffic class relies on per-hop retransmission, which would
  make ETX the right cost for that class. I found none in `libs/batman`,
  `libs/wayfinder` or `wayfinder-driver-core`.

**Recommendation for Ben:** mark this bug `scrapped`, since under the
mesh's own delivery model its headline case is not a defect. Fold the 0.031
residual into design 41's measurements once design 41 is unblocked. The
yardstick change is filed for the ml-engineer as wf-8vpj on this
branch.

## Reasons for Scrapping

The routing-engineer's measurement above: under a cost that matches how this mesh delivers (no per-hop retransmission), the relay it picks usually delivers more than the direct link, and the product metric built to fix it lowered delivery in both sweeps. The remaining −ln(p) regret belongs in design 41's measurements (wf-227), which design 34's acceptance unblocks.
