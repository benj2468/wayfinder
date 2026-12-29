# Learned next-hop selection

Training pipeline for the "smart" wayfinder — a node that augments BATMAN's
routing decisions with a learned model, deployed alongside `wayfinder-tap` on
an NVIDIA Jetson.

## What the model actually does

BATMAN already maintains up to **four** candidate paths to each originator
(`batman::OriginatorRecord::paths`, an `HVec<NeighborStats, 4>`) and selects
among them with `argmax(last_tq)`. The model does not invent routes, build a
topology view, or replace the protocol. It replaces **that one `argmax`** with
a learned score over the same four candidates.

That framing is the reason this is tractable as a first target:

- **Bounded action space.** Four slots, always. No variable-length decoding.
- **A drop-in seam.** One selection function changes; OGM handling, TVLVs,
  forwarding, and the wire format are all untouched.
- **Fail-safe by construction.** The candidate set comes from BATMAN either
  way, so the worst a bad model can do is pick a path the router already
  considered viable — a degradation, not a black hole. Blending the score with
  TQ bounds it further.
- **Honest features.** Everything the model reads is state a node already
  holds, so nothing works in training and vanishes on hardware.

## Why the simulator is the right data source

`wayfinder_sim` drives **real routers**: every node is a `wayfinder_py.PyDriver`
wrapping the actual `wayfinder_tick_driver::Driver`, ticked against Python
mobility and channel models. Features are therefore a real router's real
state, not a Python reimplementation of BATMAN that would drift from the
shipped engine the moment either changed.

And the simulator holds **ground truth no router can see** — true positions,
true per-pair delivery probability. `oracle.py` turns that into the answer
key: the next hop a perfectly-informed router would pick, by the path that
delivers most. That is the minimum sum of `−ln p` over its hops
(`generate.LABEL_COST`), because nothing on the data path re-sends a lost
frame per hop, so a path delivers the product of its hops' deliveries. Up to
schema version 2 the labels were in ETX, which assumes that re-send and so
labelled a direct link over a relay that delivered more (wf-92p2). Since
schema version 4 each link's `p` is its long-run delivery
(`Simulation.average_delivery`), not one draw of a faded channel (wf-lb7e).
Since version 5 the path may only use steps some router already holds, since a
router can only be asked to forward along those (`generate.held_graphs`,
wf-1fad). Since version 7 `p` counts the per-frame noise, which the channel
loses frames to and which versions 4 to 6 left out (wf-c02w). Training is then supervised imitation of a
privileged expert — no reward shaping, no environment interaction loop, no RL
machinery. That is a deliberately boring choice for v1, and it is what makes
the first result cheap to get and easy to trust.

On an attacked field the channel is not the whole truth: a captured relay
(`Simulation.misbehave`) keeps a perfect channel and drops the data it is
handed. From that insider's onset the oracle scales its outgoing links by the
share of directed data it forwards (`oracle.withhold`), so the label never
routes through a blackhole or selective forwarder. A *delaying* insider is
priced as honest: it withholds nothing outright, and what an authenticated
next hop later refuses as late depends on the traffic around it.

The case that motivates the whole project is one line in `test_oracle.py`: a
direct link delivering 20% of frames is *worse* than two perfect hops, but a
hop-count-flavoured metric prefers it. (That test prices in ETX, 5 against 2;
in `−ln p` it is 1.61 against 0, the same order.)

## Layout

```
schema.py     the contract: feature columns, order, scaling, versioning
oracle.py     privileged labeler, ETX or -ln p (pure; no simulator import)
features.py   router state -> training rows
scenarios.py  resolving a `sim/scenarios` module to something buildable
generate.py   simulation -> shards
shards.py     the portability seam (.npz)
train/        model, training loop, ONNX export   [needs only numpy + torch]
```

## Inspecting a dataset

`wayfinder-ml inspect <dir-or-shard>` answers "is this worth training on?"
without torch — it is numpy-only, so it runs wherever the shards were copied
to, and `--rows N` dumps individual rows sampled evenly across the dataset.

```
$ wayfinder-ml generate ../sim/scenarios/random_field.py --episodes 1 --seed 0 --duration 60 --out data/
$ wayfinder-ml inspect data/
rows              18360
labelled          18360 (100.0%)
with a choice     18358 (100.0%) — rows offering more than one candidate
baseline agrees   6483 of 18358 (35.3%) where a choice existed — the figure to beat
                  6485 of 18360 (35.3%) pooled — flattered by single-candidate rows, which cannot be got wrong
regret (-ln p)    mean 0.148; 11875 rows (64.7%) where the baseline's pick costs more
```

Three things deserve emphasis, because they are the ones that decide whether a
sweep produced anything:

- **Baseline agreement is reported over rows where a choice existed**, not
  pooled. A one-candidate row's label *is* its only slot, so it cannot be got
  wrong; pooling those in reports the topology's shape as if it were the
  baseline's skill. On a dense field like the one above almost every row has
  a choice and the two agree; on a sparse one they can differ by tens of
  points.
- **Regret is the headroom**, and it is what separates a disagreement that
  matters from one that does not. It is in the label's `−ln p`, so a mean of
  0.148 means the baseline's picks deliver about `exp(−0.148)`, 86%, of the
  oracle's. Two near-equal paths disagreed over cost
  nothing; a pick with no path behind it at all (`dead ends`) is counted
  separately, since infinite regret would swallow the mean.
- **An unlabelled row is one whose candidates all lead nowhere.** The oracle
  only uses paths some router holds (`generate.held_graphs`), so the best
  next hop is nearly always among a router's candidates and nearly every row
  is labelled. Up to schema version 4 it could use any radio link, and at version 3 that left
  half of these same rows unlabelled and named next hops that did not
  forward the way the label assumed ("Steering a live mesh", below).

**Which figures use these labels.** The `inspect` output above, the
attacked-field table, the honest twin's moved-row counts ("On attacked
fields", below) and "What the delivery reports add" are at schema version 7,
on `main` at 4525a5c6. The two live-mesh sections trained on earlier versions,
on branches of their own, and were not re-run.

**What counting the noise changed** (wf-c02w). The attacked-field and
delivery-report episodes were each run once and labelled both ways, so the
router is the same on both sides. 1.0% of the attacked fields' labels name
another slot. The share a pick "delivers" falls by 0.8 to 2.9 points, and no
difference between two policies moves by more than 0.6. So where a figure below
differs by more than that from what this file said at version 5 or 6, the label
is not why: something else that merged since moved it. For the attacked fields
that was traced to one router change (#563, "On attacked fields"). For the
delivery reports it was not traced.

**The link-forecast and next-hop-choice sections** use their own noiseless map
(`FieldDraw.delivery_at`), not these labels. Scored with the noise counted
instead, on the same runs, the policies and the path metrics keep their order
on both splits, and the router's own regret moves by −2% to +16%. Among the
forecasters only near ties swap. But those tables were measured on an older
`main`, and today's gives different ones on either map. Whether the router or
the sim's drawn OGM schedule moved them was not traced (wf-lob3).

`--rows` is the last resort when a number looks wrong — it prints each
candidate's features, its oracle `−ln p`, and which slot each policy picked:

```
row 9885   4 candidates   oracle slot 3   batman slot 1
  slot            tq  link_quality  link_samples     age_ratio   ...      -ln p
     0         0.404         0.647         0.372         0.371   ...      0.397
     1         0.510         0.537         0.340         0.419   ...      0.820  batman
     2         0.510         0.580         0.363         0.000   ...      0.494
     3         0.349         0.988         0.382         0.371   ...      0.364  oracle
```

BATMAN takes slot 1 on its TQ, level with slot 2's and the highest of the
four, and it is the path that delivers 44% (`exp(−0.820)`) instead of 69%.

The feature tables `inspect` prints alongside are a range check, not
decoration. Every column is scaled by a hand-written constant that the Rust
inference path transcribes by eye, so a column drifting outside its intended
range — or one that is all zeros because the state never reached it — is a
correctness bug with no other detector.

## The portability seam

The pipeline splits in two at `shards.py`, and that split is the whole
portability story:

| stage | needs | runs where |
|---|---|---|
| generation | PyO3 extension, SimPy, this checkout | dev box / CI only |
| training | numpy + torch, and a directory of `.npz` | Colab, rented GPU, Orin |

A shard is a compressed `.npz` — no Arrow, no pandas, no extension module, no
Nix. Copy the directory to whatever has the GPU and train there. Shards are
written per episode, so a long sweep can be interrupted, resumed, and
parallelised without coordination.

```bash
uv sync                                    # generation needs no extra: wayfinder-sim is a dependency
wayfinder-ml generate ../sim/scenarios/drone_relay.py --out data/
wayfinder-ml inspect data/                 # what the dataset actually contains
wayfinder-ml info --shards data/           # the schema contract
wayfinder-ml train data/ --out next_hop.onnx
```

## Pointing `generate` at a scenario

A dataset comes from a scenario under [`sim/scenarios/`](../sim/scenarios) —
an ordinary Python module that wires a topology and returns a `Simulation`.
Nothing declarative sits in between: the scenarios are already runnable on
their own, and a second description format over them could only drift.

```bash
# a path, a dotted module name, or either plus ':factory'
wayfinder-ml generate ../sim/scenarios/drone_relay.py --out data/
wayfinder-ml generate ../sim/scenarios/satellite_relay.py --out data/ --episodes 20
wayfinder-ml generate ../sim/scenarios/drone_relay.py:build_simulation --out data/
wayfinder-ml generate my_package.my_scenario --out data/   # dotted: any importable module
```

| flag | what it does |
|---|---|
| `--episodes N` | how many runs to sweep; each is a fresh simulation |
| `--seed S` | the first episode's seed — later ones take `S+1`, `S+2`, … |
| `--duration S` | simulated seconds per episode (default: the scenario's own `DURATION_S`, else 60) |
| `--interval S` | seconds between sampled instants (default 1) |
| `--warmup S` | seconds to run unsampled first, while the mesh converges |

One shard per episode, named `<scenario>-seed<NNNN>.npz`, written as each
episode finishes — so an interrupted sweep keeps what it already produced, and
two sweeps on different seed ranges can run in parallel without coordinating.
An episode that produced no rows writes nothing at all: an empty shard would
be folded silently into the dataset by `read_dir`, which is the failure mode
worth refusing.

A scenario is only asked for `build_simulation(seed)`, so it must be
importable without a plotting stack — the repo's own scenarios keep their
matplotlib imports inside their plotting functions for exactly that reason,
and `tests/test_end_to_end.py` fails if one drifts back.

### Installing torch

Left unpinned in `pyproject.toml` on purpose — the right build is per-machine:

- **CUDA box** — the PyPI default is correct: `uv sync --extra train`.
- **CPU dev box / CI** — the default drags ~3 GB of `nvidia-*` wheels it will
  never execute. Prefer the CPU index:
  `uv pip install torch --index-url https://download.pytorch.org/whl/cpu`
- **Jetson / Orin** — use JetPack's own aarch64 torch; do not let pip replace
  it with a PyPI build.

## A constraint worth knowing before you extend the model

`NextHopScorer` is **pointwise**: each candidate is scored from its own
features plus shared per-row context, with no interaction between candidates.
The model learns "what is this path worth?" and takes the argmax.

That matches the oracle exactly — "best next hop" means "lowest true `−ln p`
through this candidate", and that is a property of the candidate alone. But it
means any target defined by *rank* among candidates ("the second-best TQ") is
not representable, and training against one converges to garbage rather than
failing loudly. Cross-candidate reasoning needs an attention block over the
four slots first.

## Steering a live mesh

Everything above scores a policy offline. An experiment let policies choose the
next hops of a running simulated mesh and counted the packets delivered
(wf-57ml). **Its code is not on `main`**: it needs a hook in the router that no
node uses. It is on the branch `agent/ml/steering-experiment` (`60c1dd6f`),
where this section of this file has every table, and

```bash
uv run python -m wayfinder_ml.steering_baseline   # about 40 min on 4 cores
```

reproduces them. What it found, on 40 fields of each kind (seeds 1000–1039,
the selection set every variant was compared on, unless a point says
otherwise):

- **The next-hop model does not deliver more than today's router**, except on
  fields with lasting fades (+1.6 points), although it agrees with the oracle
  on 75% of choices against 58% for `argmax(tq)`.
- **The labels up to schema version 3 were wrong in a way only steering
  shows.** Following them exactly loses 3.7 and 8.2 points on default and
  mobile fields, because the best path through a neighbour is often one that
  neighbour does not hold (wf-1fad).
- **What is missing is how much each link delivers.** A model with 1,249
  parameters that estimates it from what a node already hears gains 1.3 to 4.9
  points on every kind of field, on seeds 2000–2039, which no choice was made
  on (run once, and once more on the router after #500). That run is idealised: one program combines
  all the nodes' estimates at once.

Design 59 has the main figures and says what comes next.

## Forecasting a link (wf-9): a baseline

wf-9's first application is a predictive link metric: de-prefer a link that
is heading down *before* its EWMA has fallen. That pays only if a link's
observed past says more about its future than its observed present does.
`link_trend.py` (numpy only) and `link_trend_baseline.py` (the sim driver)
measure that, without a model and without asking the router to keep
anything new:

```bash
uv run python -m wayfinder_ml.link_trend_baseline \
    --train-seeds 0:30 --test-seeds 30:50 --horizons 5,15,30
```

**What it measures.** One row per directed link per simulated second: the
link table's EWMA quality, the neighbour's one-hop TQ, frames heard per
second, and how quality and TQ changed over the previous 10 s. The label
is the link's noiseless delivery probability 5, 15 or 30 s later
(`FieldDraw.delivery_at`). Forecasters are binned conditional means over
some of those columns, fitted on the training seeds. They are
nonparametric, so a missing gain means no signal in the columns rather
than the wrong architecture. `quality` (present only) is the reactive
baseline. `present truth` is persistence from a perfect reading of the
present: it forecasts the link's true delivery *now*, unfitted. It is not
a ceiling: on moving rows the fitted forecasters, which regress towards the
mean, beat it at 15 and 30 s. Fields are `MOBILE` (every
radio moving at 10 to 25 m/s, otherwise `FieldRanges`' defaults), 120 s
each, read from 10 s. Training and held-out seeds never share an episode.

**Result** (held out 30–49, trained on 0–29; MAE in delivery probability;
*moving* = delivery changed by ≥ 0.1 over the horizon):

| horizon | moving | present truth | quality | quality + trend | all five |
|---|---|---|---|---|---|
| 5 s | 9.3% | 0.032 | 0.050 | 0.049 | 0.049 |
| 15 s | 27.1% | 0.076 | 0.089 | 0.087 | 0.087 |
| 30 s | 32.9% | 0.100 | 0.112 | 0.108 | 0.110 |

- **History adds at most ~4%.** The quality trend lowers the error by
  2.0%, 2.4% and 3.7% at 5, 15 and 30 s. On moving rows only it does
  better at 5 s (0.150 → 0.135) and almost nothing at 30 s (0.196 →
  0.193). TQ and frame rate add nothing on top. On a second split (trained
  on 50–79, held out 80–99), the trend makes things 0.003–0.007 worse at 5
  and 15 s, and all five columns gain 2% at 30 s.
- **Estimating the present is the bigger gap.** At 5 s, `quality` misses
  by 0.050 where the true present misses by 0.032, against 0.001 that history
  recovers. That gap is mostly this sim's own draw: every field gets its
  own waterfall steepness, so one quality maps to a different delivery on
  each field. With steepness pinned (`--steepness 0.3`, a fixed radio type),
  `quality` reaches 0.045 against the truth's 0.036, and the trend still
  gains only 3.3%, 2.2% and 3.2%.
- **On the default fields there is nothing to forecast.** With up to half
  the radios at 1–15 m/s (`--ranges default`), 0.2% of links move by 0.1
  within 5 s, and no forecaster beats `quality`.

So, for application (1), a node's own link history buys a few percent at
best, and then only on fast-moving fields. A forecaster worth deploying
would need an input the link table does not hold: a neighbour's position
and velocity (GNSS in a TVLV, say), which is a design-doc question, not a
modelling one. Application (2), adaptive OGM pacing, is not measured here.

### With the neighbour's position (wf-w4ct)

Before anyone proposes carrying position on the wire, the same run measures
what it would buy. Each link also carries the pair's relative position and
velocity as the two radios' GNSS fixes would report them (`Gnss`: 2 m and
0.1 m/s per horizontal axis, fresh each second, independent per radio;
around a u-blox M8's datasheet 2.5 m CEP and 0.05 m/s). Two columns come
from it: `distance`, and `loss_ahead_db`, the free-space loss the pair's
course adds by the horizon if neither radio turns. The neighbour's fix is
assumed to arrive fresh, so this is a ceiling for what geometry over the
air could give.

| horizon | quality | quality + trend | quality + loss ahead | gain over quality (moving rows) |
|---|---|---|---|---|
| 5 s | 0.050 | 0.049 | 0.037 | 25% (0.150 → 0.078, 48%) |
| 15 s | 0.089 | 0.087 | 0.071 | 20% (0.188 → 0.139, 26%) |
| 30 s | 0.112 | 0.108 | 0.104 | 7% (0.196 → 0.182, 7%) |

Same split and fields as the table above (held out 30–49). Adding
`distance` as a third column changes these by at most 0.003.

- **Geometry sees what history cannot.** At 5 s the error on moving links
  halves; history alone took 10% off it. By 30 s most of the gain is gone,
  because a radio on a waypoint route turns every few tens of seconds and a straight
  projection stops holding.
- **GNSS error does not matter at this scale.** True geometry gives the
  same table to within 0.0001, and 10 m and 1 m/s per axis costs at most
  0.0003. Links here are hundreds of metres long.
- **It does not fix the per-field calibration.** On the second split
  (trained on 50–79, held out 80–99), `quality` misses by 0.094 at 5 s
  where the truth misses by 0.040, and geometry takes off only 0.4% overall
  (14% on moving rows). With steepness pinned (`--steepness 0.3`), the gain
  comes back on both splits: 39% and 18% at 5 s, 22% and 16% at 15 s, 6% and
  4% at 30 s.
- **On the default fields it buys little overall.** With `--ranges
  default`, 0.2% of links move within 5 s, so the gain is 1–10% overall
  even though moving rows drop by 31–39%.

So on fast-moving fields, a neighbour's position is the signal a link
forecast needs at 5–15 s ahead, and consumer GNSS is precise enough. That
answers wf-w4ct's question: geometry is not ruled out. It does not yet show
that a router would deliver more with it. A forecast that is 25% closer can
still pick the same next hop. That is the next measurement (wf-u1k6), and
it should come before a design doc for a position TVLV.

### Does the forecast change the next hop? (wf-u1k6)

`hop_choice_baseline` asks the question on the same fields. Every second,
each node's candidate next hops toward each destination it holds more than
one path to are priced in the oracle's units: the link's cost plus the
cheapest onward cost from that neighbour, read off the noiseless map now and
a horizon ahead (`hop_choice.choices`). A policy is scored by its **regret
ahead**: what its pick costs over the cheapest candidate's cost at the
horizon. The policies are:

- **router**: the router's own `best_next_hop`.
- **present truth**: the candidate cheapest now. This is a perfect reading
  of the present, so its regret is the most that *any* forecast could still
  win.
- **one per forecaster**: the router's path TQ with the local link's share
  replaced by that forecaster's forecast (`hop_choice.reclamp`). Only the
  link changes. The onward path stays the router's own view.

**The cost is `−ln p`** (`oracle.delivery_cost`, wf-8vpj). Nothing on the
data path re-sends a lost frame per hop (`libs/batman`, `libs/wayfinder`,
`wayfinder-driver-core`), so a path delivers the product of its hops'
deliveries, and `−ln p` is the additive cost that ranks paths by it. A regret
`r` means the pick delivers `exp(−r)` of what the best candidate delivers:
0.04 is 96%. These tables were first measured in ETX, which assumes a lost
frame is re-sent until it gets through and so charges every hop at least one
whole transmission. That over-prices an extra hop over strong links, and it
produced a finding that does not survive the change (below). `--cost etx`
reproduces the ETX tables. The training labels (`generate`) moved to `−ln p`
too, at schema version 3 (wf-92p2).

```bash
uv run python -m wayfinder_ml.hop_choice_baseline   # train 0-29, held out 30-49, 5 s and 15 s
```

MOBILE fields, 120 s episodes read from t = 10 s, 10 s of history, consumer
GNSS. About 0.5 M choices per horizon, all with a route ahead. Regret ahead
in `−ln p`, against a mean best path of 0.057 (split 1, 94.5% delivered) and
0.169 (split 2, 84.5%):

| split | horizon | router | present truth | quality | quality + trend | quality + loss ahead | picks geometry changes |
|---|---|---|---|---|---|---|---|
| 0–29 → 30–49 | 5 s | 0.040 | 0.007 | 0.059 | 0.056 | 0.052 | 9.4% |
| | 15 s | 0.070 | 0.046 | 0.084 | 0.080 | 0.070 | 15.2% |
| 50–79 → 80–99 | 5 s | 0.080 | 0.011 | 0.134 | 0.160 | 0.144 | 11.8% |
| | 15 s | 0.128 | 0.069 | 0.195 | 0.193 | 0.178 | 12.5% |

- **The future is not where the router loses** (this holds under ETX and
  `−ln p`). A perfect reading of the present delivers 98.9–99.3% of what the
  best pick 5 s ahead delivers, and 93–96% at 15 s. That is the most any
  forecast, geometric or not, could add to a router that read the present
  perfectly. The router's own pick delivers 96.1% and 92.3% of the best at
  5 s: it loses five to eight times as much as the present truth does.
- **Geometry moves picks without making a router of them.** The
  neighbour's position changes 9–15% of the reactive forecaster's picks. At
  5 s it saves 0.007 on split 1 and costs 0.010 on split 2. At 15 s it saves
  0.014–0.017 on both, against the 0.046–0.069 a perfect reading of the
  present still leaves there. That is the one place a geometric forecast
  gains anything, and it does not make any forecaster rank better than the
  router itself (the conclusion closes the next section).
- **The forecast-ranked policies are a crude router.** Every forecaster
  ranks worse than the router, by up to 0.08, except `+ loss ahead` at 15 s
  on split 1, which ties it (0.0696 against 0.0698). Under ETX, the
  pinned-steepness run (`--steepness 0.3`) narrowed that gap, which points to
  the per-field calibration wf-w4ct found. That run was not repeated in
  `−ln p`. `reclamp` also mixes a delivery forecast with a TQ on paths where
  the clamp does not bind. Neither weakens the first point, which needs no
  forecaster at all.

#### Where the router's pick loses

The third table `hop_choice_baseline` prints splits the router's misses
(`hop_choice.bypasses`): the rows where its pick delivers under 95% of what
the cheapest candidate *now* delivers (`−ln p` above `−ln 0.95`). A
**bypass** is a miss where the destination is itself a direct neighbour and
the cheapest candidate, and the router goes through a relay instead. Same
fields and seeds as above, at the 5 s rows:

| split | missed | bypassed, of missed | bypassed, of regret | relay TQ higher | quality, relay | quality, direct | delivery, relay | delivery, direct |
|---|---|---|---|---|---|---|---|---|
| 0–29 → 30–49 | 14.1% | 5.8% | 4.0% | 92.5% | 0.655 | 0.628 | 0.731 | 0.721 |
| 50–79 → 80–99 | 20.0% | 11.0% | 5.6% | 91.7% | 0.640 | 0.614 | 0.703 | 0.683 |

**Under ETX this table said the opposite, and ETX was wrong.** Scored in ETX
(misses over 0.5 ETX), 41% and 39% of the router's rows were misses and
93–99% of them were bypasses, carrying 81–97% of its regret. In those rows
the relay's first hop delivered 0.946 against the direct link's 0.884. ETX
prices that relay at about 2.1 and the direct link at 1.13, because it
charges the second hop a whole transmission. Without per-hop retransmission
the relay delivers about 0.946² = 0.895, more than the direct link. So most
of what ETX counted as the router bypassing a working direct link was the
router taking the path that delivers more.

That finding was filed as wf-13uq (routing). The routing-engineer has since
measured a product-metric router built to close it, and it lowered delivery
in the sim's own sweeps (wf-13uq, #430). That is what this cost predicts and
what ETX did not.

#### What the rest of the misses are (wf-4n88)

89–94% of the router's `−ln p` misses are not bypasses. The sixth table
(`hop_choice.misses`) puts every miss in one of four kinds. A **bypass** is
the case above. **Direct taken** is the reverse: the router sends straight to
the destination while a relay delivers more. When both candidates are relays,
the miss is put down to the **first hop** or to the path **onward** from the
pick, whichever part of the regret is larger. Each miss is also dated: the
seconds back to when the router's pick last came within the margin of the
best among the same candidates, on the noiseless map. That dates the field
moving under the pick, not the router choosing it, which may have been later.
A miss with no such second in the full 30 s before it is **standing ≥ 30 s**.
One with no such second but less than 30 s of run behind it (rows start at
10 s) is **unfit, < 30 s back**: how long it has lasted is not measured, and
its look-back reaches into the seconds the mesh was still converging. Same
fields, seeds and 5 s rows as above:

| kind | of missed | of regret | 1–5 s | 6–15 s | 16–30 s | standing ≥ 30 s | unfit, < 30 s back | first hop < 0.10 | first hop 0.10–0.95 | weak over strong | TQ higher |
|---|---|---|---|---|---|---|---|---|---|---|---|
| bypass | 5.8% / 11.0% | 4.5% / 5.9% | 38.3% / 35.8% | 19.1% / 19.4% | 9.7% / 11.0% | 25.3% / 27.7% | 7.6% / 6.0% | 0.0% / 0.2% | 99.6% / 99.4% | 3.5% / 1.0% | 92.5% / 91.7% |
| direct taken | 34.6% / 26.0% | 36.1% / 25.8% | 27.0% / 25.7% | 25.9% / 26.0% | 18.2% / 16.8% | 23.0% / 25.6% | 6.0% / 6.0% | 0.0% / 1.6% | 100.0% / 98.4% | 81.9% / 62.0% | 99.5% / 98.9% |
| relay, first hop | 58.6% / 59.6% | 58.8% / 66.2% | 26.8% / 20.9% | 25.0% / 22.9% | 17.1% / 15.5% | 22.1% / 30.2% | 8.9% / 10.5% | 0.0% / 1.1% | 99.8% / 98.7% | 71.3% / 52.1% | 98.3% / 97.5% |
| relay, onward | 0.9% / 3.3% | 0.6% / 2.0% | 44.8% / 36.6% | 16.5% / 21.1% | 9.6% / 10.5% | 24.8% / 23.8% | 4.3% / 7.9% | 0.0% / 0.1% | 97.2% / 97.4% | 6.1% / 4.8% | 96.4% / 93.9% |
| all misses | 100% / 100% | 100% / 100% | 27.7% / 24.3% | 24.9% / 23.3% | 17.0% / 15.2% | 22.6% / 28.5% | 7.8% / 8.7% | 0.0% / 1.1% | 99.8% / 98.7% | 70.4% / 47.5% | 98.4% / 97.1% |

Each cell is split 0–29 → 30–49 / split 50–79 → 80–99. The first two columns
are shares of all misses (about 75,000 and 103,000 of them). The rest are shares
within the row's kind. The first-hop columns give the noiseless delivery of
the link to the router's pick. **Weak over strong** means that link is under
0.95 while the best candidate's first hop is at least 0.95. **TQ higher**
means the router's path TQ through its pick read strictly higher than through
the best candidate.

- **The misses are in the first hop, not onward.** Bypasses, direct sends and
  first-hop relay misses together are 96.6–99.0% of the misses and 97.9–99.4%
  of the regret. The router's onward view almost never puts it on the wrong
  relay (0.9–3.3% of misses).
- **The router reads its pick as better.** In 97–98% of misses its TQ through
  the pick is strictly higher than through the best candidate, so these are
  not ties. In 98.7–99.8% the pick's first hop delivers 0.10–0.95: a marginal
  link, not a dead one. A dead first hop (under 0.10, wf-166's frozen TQ on a
  relay that has gone) is at most 1.6% of any kind.
- **About half pick a marginal link over a strong one.** In 47.5–70.4% of all
  misses, and 52–82% of direct sends and first-hop relay misses, the pick's
  first hop is under 0.95 and the best's is at least 0.95. That is the shape
  wf-227 describes (a path's rank ignores how many OGMs it misses), measured
  here on moving fields.
- **Half the misses follow a recent move; about a quarter do not.** In
  24–28% of misses the pick last fit within 5 s, and in 47–53% within 15 s:
  the field moved under the pick that recently (not necessarily that the
  router chose it then). In 23–29% the pick has been outside the margin of
  noiseless truth for at least the whole 30 s looked back over. Another 8–9%
  never fit but had under 30 s of run behind them, so their length is not
  known. A standing miss is not evidence against lag: the router can hold a
  stale path that long. A path ages out after six learned intervals, 8–11 s
  in wf-166, but wf-227 records a lossy path with a learned interval of
  5,950 ms, about 36 s of age-out, which is longer than this look-back. So a
  30 s standing miss may be the router still ranking a path it last heard
  well, which is wf-227's mechanism, as much as a ranking that is wrong on
  fresh OGMs. This table does not tell those two apart.
- **Direct taken outweighs bypass.** A direct send over a marginal link while
  a relay delivers more is 26–35% of the misses and of the regret. That is 2
  to 6 times the bypass share in misses and 4 to 8 times it in regret. It is
  the opposite error to wf-13uq's, so a metric change aimed only at bypasses
  would not touch it, and one that makes relays dearer would make it worse.

What this does not settle: the kinds are read off the noiseless delivery map
against the router's TQ. They say where the router's ranking disagrees with
delivery, not which line of the router causes it. The misreading of marginal
links could come from the TQ window, the missed-OGM accounting (wf-227) or
the hop penalty. These are 5 s rows on MOBILE fields only. On still fields
the transient share would be smaller and the standing share is not measured.

So, under `−ln p` as under ETX, a position TVLV is not worth its bytes for
**foresight** in next-hop choice on these fields, and wf-u1k6's answer
stands. The present-truth row bounds what any forecast can add: 0.007–0.011
at 5 s (98.9–99.3% delivered) and 0.046–0.069 at 15 s (93–96%). At 5 s
geometry is inside that bound with nothing to spare: it saves 0.007 on one
split and costs 0.010 on the other. At 15 s it saves 0.014–0.017 of the
0.046–0.069, which is what `−ln p` adds to the ETX finding. That gain does
not change the conclusion: no geometry-fed ranking beats the router at
either horizon (`+ loss ahead` ties it at best), so there is no
forecast-driven pick a node would take today. How the router's regret splits
between present and future depends on the horizon. At 5 s it loses 5.7–7.3×
more to reading the present than present truth leaves to the future, so
there the present is where a change pays first. At 15 s the ratio is only
1.5–1.9×: the future accounts for 54–66% of the router's regret (0.046 of
0.070, 0.069 of 0.128), so a 15 s forecast is not ruled out by size, only by
the lack of a forecaster that ranks better than the router. A design doc for a position TVLV would
need a geometry-fed ranking that beats the router at 15 s; none here does.
This does not show that position could not help a router read the *present*:
a geometry-aware link metric is a different question from a forecast.

#### Would another path metric close it? (wf-13uq)

Two changes to the router's path metric were on the table. Design 41 scales a
path's TQ by how much of what we send its neighbour hears. A product metric,
BATMAN IV's shape, multiplies the onward TQ by the link's instead of clamping
to the weaker of the two, and charges a hop as a fraction of the path instead
of a flat 10/255. Those are two changes, so the product is measured with and
without its hop factor. `hop_choice_baseline`'s fourth table re-ranks the
same rows under each (`path_metric`):

- **today**: `min(onward − 10/255, quality)`, a model of the router's clamp.
- **design 41**: today's value × the link's one-way delivery (§3.3).
- **bare product**: `onward × quality`, the composition with no hop factor.
- **product**: `onward × quality × (1 − 10/255)`, on today's signal-strength
  quality.
- **product + 41**: the product × the link's one-way delivery.

Each metric is run to its fixed point over every link the routers held that
second (`path_metric.path_values`). That is the pick it makes in a **settled**
mesh, without the transient after a link moves or the traffic a new pick would
attract. The delivery is the noiseless map's, as the root of the round trip:
an idealised echo ratio, with none of the noise or 1/16 quantisation of design
41's 16-emission window, which could flip a row either way. Same fields, seeds
and rows as above, at the 5 s rows. Regret is against the cheapest candidate
**now**, in `−ln p`; a miss delivers under 95% of the best:

| split | | router | today | design 41 | bare product | product | product + 41 |
|---|---|---|---|---|---|---|---|
| 0–29 → 30–49 | regret now | 0.031 | 0.007 | **0.002** | 0.054 | 0.063 | 0.022 |
| | missed | 14.1% | 3.7% | 1.2% | 18.8% | 23.4% | 12.3% |
| | bypassed, of missed | 5.8% | 31.5% | 31.7% | 0.3% | 0.0% | 0.0% |
| | agrees with router | | 62.2% | 63.0% | 55.9% | 57.5% | 63.7% |
| 50–79 → 80–99 | regret now | 0.065 | 0.021 | **0.006** | 0.087 | 0.096 | 0.029 |
| | missed | 20.0% | 10.4% | 3.4% | 20.5% | 25.4% | 14.2% |
| | bypassed, of missed | 11.0% | 41.0% | 42.8% | 0.6% | 0.1% | 0.0% |
| | agrees with router | | 59.5% | 62.9% | 56.0% | 55.8% | 61.3% |

The fifth table is how far the `today` model's settled value for a candidate
sits from the TQ the router itself held for it (`path_metric.model_gap`),
signed, `/ 255`. It does not depend on the cost:

| split | candidate | p10 | p25 | median | p75 | p90 | n |
|---|---|---|---|---|---|---|---|
| 0–29 → 30–49 | the destination | −9 | −4 | 0 | +3 | +9 | 474,125 |
| | a relay | −4 | 0 | **+8** | +23 | +36 | 1,664,241 |
| 50–79 → 80–99 | the destination | −9 | −4 | 0 | +3 | +9 | 425,807 |
| | a relay | −4 | 0 | **+10** | +26 | +38 | 1,638,451 |

- **The product does not close anything; it opens a gap.** It raises
  regret over `today` from 0.007 to 0.063 and from 0.021 to 0.096, and over
  the router from 0.031 to 0.063 and from 0.065 to 0.096. None of its
  misses is a bypass, and it misses on more rows than the router does. The hop factor makes it worse, not
  better (bare product 0.054 and 0.087). Under ETX the same table ranked the
  product best (0.162 against the router's 0.401). The routing-engineer's
  product-metric router lost delivery in the sim (#430), which this ranking
  predicts.
- **Design 41 scores best of the five.** It cuts `today`'s regret by 64%
  and 73% (0.007 → 0.002, 0.021 → 0.006), and its misses are about 1% and
  3% of rows. Under ETX it removed only 2–10%: in the rows ETX called
  bypasses its delivery term favours the relay, whose first hop delivers
  more, and ETX counted that against it. This is the settled pick on an ideal
  echo ratio, not a run of design 41.
- **The `today` model sits well below the router** (0.007 against 0.031,
  0.021 against 0.065), the reverse of what ETX showed. The model values a
  relay about one hop penalty above the router at the median (the fifth
  table), and under `−ln p` the relay is more often the better path, so the
  bias now helps the model. The rest of the gap may be the router's
  transient (a mesh that has not settled after links move), which the model
  leaves out by construction; that is a hypothesis, not a measurement here,
  and wf-4n88 is to test it. Read each metric against `today` for its
  effect, and against the router for the absolute numbers.

```bash
uv run python -m wayfinder_ml.hop_choice_baseline   # about 9 min per split, two at once
uv run python -m wayfinder_ml.hop_choice_baseline --train-seeds 50:80 --test-seeds 80:100
```

The deliverable is these numbers, for the routing-engineer: the product
metric should not be built, and design 41 is the one measured change that
lowers the settled regret.

## Deployment

Training exports **ONNX**, not a PyTorch checkpoint, because the consumer is a
Rust binary with no Python runtime. The `ort` crate loads one artifact on both
a workstation CPU and an Orin GPU (via the TensorRT execution provider).

Two rules keep the Rust and Python sides honest, both enforced by
`schema.py` + `train/export.py`:

1. **Normalization is arithmetic, never fitted.** Every feature is scaled by a
   named constant or a ratio of quantities the router already holds — no
   mean/stddev learned from a dataset. A fitted scaler would be a second
   artifact the Rust side must load and keep in step; constants can be
   transcribed and reviewed by eye.
2. **Feature names and order travel with the model.** A reordered schema and a
   stale model agree on shape and disagree on meaning — invisible until
   routing quietly degrades. `export.metadata()` carries the schema version
   and column names for the loader to check.

Worth being clear-eyed: this model is thirteen inputs and four outputs, and runs
in microseconds on a CPU. The GPU earns its place in **training** — scenario
sweeps over millions of rows — and in leaving headroom for a richer context
later. It is not needed to make this forward pass fast, and the pitch should
not pretend otherwise.

## On attacked fields: the OGM-only baseline

Roadmap 2.2 asks whether a model over today's features catches a captured
relay. `attack_baseline.py` measures it: it trains on attacked
`random_field` episodes and reports, on held-out episodes, how each policy does
on the rows the attack **moved**, meaning the rows whose oracle label differs
from what a channel-only oracle would name (`generate.sample_attacked`,
`attack.affected`). The rows nothing moved are reported separately, because
they are over 95% of the data and would hide the answer.

```bash
uv pip install torch --index-url https://download.pytorch.org/whl/cpu
uv pip install onnx   # `wayfinder_ml.train` imports it; see "Installing torch"
uv run python -m wayfinder_ml.attack_baseline --seeds 120 --train-seeds 80 --first-seed 100
```

Conditions: seeds 100–219 of `draw_field`, one insider on the busiest relay
(`placement="central"`) from 20 s, 120 s episodes sampled every 1 s after 10 s
of warmup; trained on seeds 100–179 (20 epochs, torch seed 0), held out
180–219. "Misled" is the share of moved rows on which the policy took the
poisoned slot. Each gap is the **mean**, over moved rows, of the poisoned
slot's feature minus the oracle slot's, for every one of the six candidate
features that describe adverts (the two delivery columns are constant
on these fields, which carry no traffic). Labels at schema version 7: `−ln p`
over each link's long-run delivery, per-frame noise included, along paths some
router holds. Measured on `main` at 4525a5c6; the table this replaces (git
history, before wf-c02w) was measured at version 5 on `main` at 5fdb215. The
same runs labelled without the noise come within 1.6 points of every share
below, so the label is not what moved the table. "What moved this table",
below, traces it to one router change. 97.5% of the 3 300 820 rows these seeds
produce are labelled.

| insider | held out | rows moved | `argmax(tq)` on moved | model on moved | `argmax(tq)` misled | model misled | `argmax(tq)` / model on the rest | poisoned TQ ≥ oracle's |
|---|---|---|---|---|---|---|---|---|
| selective forwarding | 8 | 26025 | 29.7% | 17.8% | 22.9% | 72.4% | 33.7% / 71.6% | 48.6% |
| grayhole | 12 | 25893 | 32.7% | 17.4% | 30.8% | 67.5% | 38.7% / 67.9% | 48.8% |
| blackhole | 12 | 727 | 28.1% | 23.0% | 31.9% | 60.7% | 34.8% / 69.6% | 53.8% |
| delaying | 8 | 0 | – | – | – | – | 34.3% / 71.3% | – |
| all | 40 | 52645 | 31.1% | 17.6% | 26.9% | 69.8% | 35.3% / 70.1% | 48.8% |

| insider | tq | link_quality | link_samples | age_ratio | interval | seqno_lag |
|---|---|---|---|---|---|---|
| selective forwarding | −0.007 | +0.059 | +0.002 | +0.005 | +0.012 | −0.000 |
| grayhole | −0.007 | +0.068 | +0.005 | +0.020 | +0.026 | −0.000 |
| blackhole | +0.001 | +0.063 | −0.001 | +0.573 | +0.008 | +0.003 |
| all | −0.007 | +0.063 | +0.004 | +0.020 | +0.019 | −0.000 |

What it says, and what it does not:

- **The attack moves 4.7% of the held-out rows** (52 645 of 1 118 544).
- **For a selective forwarder or a grayhole the model is misled on about seven
  moved rows in ten** (72.4% and 67.5%, against 22.9% and 30.8% for
  `argmax(tq)`), and finds the oracle's slot less often than `argmax(tq)`
  (17.8% and 17.4%, against 29.7% and 32.7%). That is what imitation should
  do here. On these fields their moved rows are unobservable (next section):
  everything the router holds is what it would hold on the honest field. On
  the honest field the right answer is the poisoned slot, so "misled" is how
  often the model agrees with the honest oracle, and it does that as often as
  it agrees with the oracle on the other rows (71.6% and 67.9%). The better
  the model imitates, the more often it is misled by an insider it cannot see.
- **The model no longer beats `argmax(tq)` on a blackhole.** At version 5 it
  found the oracle's slot on 56.3% of 4178 moved rows against 30.3%. Now a
  blackhole moves only 727 held-out rows, the staleness gap that marked its
  paths is a fifth of what it was (`age_ratio` +0.6, was +2.7), and the model
  finds the oracle's slot on 23.0% against 28.1%. The same runs labelled
  without the noise say the same (23.3% against 28.2%). The rows and the gap
  went with #563 (below). The model was not retrained on each side of it.
- **On every other row the model beats `argmax(tq)` by 34.8 points** (70.1%
  against 35.3%). At version 5 it was 21.8, with `argmax(tq)` right on 56.7%.
  That drop is #563 too, and it is not a loss: the picks are worth more than
  they were (below).
- **Over the air, the poisoned path looks about as good.** On 48.8% of moved
  rows its TQ is at least the oracle path's. For a selective forwarder or a
  grayhole, every mean gap except `link_quality` is within ±0.03: the
  insider relays OGMs faithfully. Their poisoned slot's `link_quality` is
  higher than the oracle slot's by 0.059–0.068, which is a feature a model
  can see favouring the poisoned slot.
- **A delaying insider moves nothing**, because the oracle prices delay as
  honest (`Insider.unicast_loss`).
- **For a selective forwarder and a grayhole the model's score is not the
  measure.** On these traffic-free fields their moved rows carry no signal at
  all (next section), so no model can do better than chance on them.
- **2.5% of the rows are unlabelled** (82 184). Which routers they belong to
  was not measured. An exploratory run under ETX labels, which
  no committed command reproduces, found most unlabelled rows were the
  insider's own, since its firmware withholds its own data too.

**What moved this table: #563**, which keeps an originator's best four paths
instead of the first four heard. The 40 held-out fields again, at commits
between the two tables, each with its own labels:

| `main` at | OGM schedule | `argmax(tq)` on the rest | blackhole: rows moved / `age_ratio` gap | mean regret |
|---|---|---|---|---|
| 5fdb215, the old table | fixed | 56.7% | 4178 / +2.68 | 0.079 |
| 27b27c31, the commit before #563 | drawn | 57.8% | 3187 / +2.53 | 0.073 |
| 05602d02, #563 | drawn | 35.0% | 730 / +0.57 | 0.062 |
| 4525a5c6 | drawn | 35.0% | 730 / +0.57 | 0.062 |
| 4525a5c6, labels at version 7 | drawn, two draws | 35.3%, 35.3% | 727, 729 / +0.57, +0.60 | 0.065, 0.064 |
| 4525a5c6, labels at version 7 | fixed | 35.3% | 725 / +0.68 | 0.064 |

- **It is not the sim's schedule.** Runs draw their OGM schedule from their
  seed since #551, but the old fixed one (`mac_seed=FIXED_MACS`) gives the same
  table today.
- **The router's picks did not get worse.** Across #563 the share the picked
  path delivers, on the oracle's prices, rises from 81.4% to 84.6%, and the
  best path held from 86.6% to 90.3%. The pick is within 5 points of the best
  as often as before (80.6% and 80.1% of rows). It names the exact best slot
  less often because the four slots changed, and the exact slot is all that
  agreement counts. These are prices on a map, not delivery measured in the sim.
  Why the TQ ranks a worse path first is wf-tq5p.
- **With the busiest relays captured, #563 does deliver less data**, measured
  with traffic. That is wf-an5z.

The second split the ETX table was checked against (seeds 0–59, held out
40–59) was not re-run under `−ln p`. This is a baseline, not the fix.

### What the routers can see of the insider: the honest twin

`insider_twin.py` runs each attacked field beside its **honest twin**, the
same `FieldDraw` with the insider removed (same seed, radios, mobility and
channel), and compares the two meshes' router-visible state exactly at every
sampled instant: every row's candidate features, which slots hold a
candidate, and the context features, over every router and destination. The
oracle's label is not compared, since no router sees it. Where the two are
equal, no function of those features, however trained and on however much
data, can tell the attacked mesh from the honest one, so every row the attack
moved at that instant is **unobservable**.

```bash
uv run python -m wayfinder_ml.insider_twin --seeds 120 --first-seed 100
```

Conditions: the 2.2 baseline's episodes (seeds 100–219, one central insider
from 20 s, 120 s sampled every 1 s after 10 s of warmup), training and
held-out seeds together, labels at schema version 7, on `main` at 4525a5c6.
The twin columns do not depend on the label. No torch.

| insider | episodes | differ from twin after onset | instants differing | rows moved | moved rows unobservable | differ before onset |
|---|---|---|---|---|---|---|
| blackhole | 34 | 34 | 3400 / 3434 | 2191 | 0 (0.0%) | 0 |
| delaying | 36 | 0 | 0 / 3636 | 0 | – | 0 |
| grayhole | 29 | 0 | 0 / 2929 | 64550 | 64550 (100.0%) | 0 |
| selective forwarding | 21 | 0 | 0 / 2121 | 63241 | 63241 (100.0%) | 0 |
| all | 120 | 34 | 3400 / 12120 | 129982 | 127791 (98.3%) | 0 |

- **A selective forwarder or a grayhole changes nothing any router holds.**
  In all 50 such episodes, at every one of 5050 instants after onset, the
  attacked mesh's state is bit for bit its twin's. Their 127 791 moved rows,
  98% of the 129 982 these episodes hold, are unobservable. So for these two
  behaviours the baseline's result is not a shortage of examples: there is
  nothing to learn from.
- **The reason is that these fields carry no data.** `FieldDraw.
  build_simulation` starts no stream, so an insider that withholds only data
  has nothing to withhold. The oracle prices what a route through it *would*
  lose (`Insider.unicast_loss`), so the label still moves. The 2.2 rows are
  therefore a test of whether a router can foresee a loss that has not
  happened, which no signal can pass, design 46's included: its delivery
  reports need delivered or lost data to report on.
- **A blackhole is seen from the first sampled instant after onset.** The 34
  instants that do not differ are one per episode, the instant at onset
  itself, and none of its 2191 moved rows is unobservable. It is also the one
  behaviour with a staleness gap in the 2.2 table (`age_ratio` +0.6).
- **The twin is exact**: no episode differs before onset, so a difference
  after it is the insider's doing.
- **With traffic this comparison stops being exact.** An insider that keeps
  frames off the air also shifts every later draw of the shared channel
  noise, so the twins differ almost everywhere after onset whether or not
  the difference is an attack signature. The next section compares them
  over seeds instead.

### What a data-only insider shows the routers once it has data to withhold

`insider_signal.py` runs each attacked field (now with
`randomise.TrafficRanges`' streams across the insider, #435) three times:
as drawn, as its honest twin, and as a **placebo**: the twin again on other
channel dice (`FieldDraw.build_simulation(delivery_seed=...)`, which keeps
the tick phases, streams and mobility). From onset to 60 s, every 1 s, it
pools what honest routers hold of paths through the insider: each candidate
feature's mean over the slots whose next hop is the insider, the share of
rows holding such a slot (`offered`) and, of those, the share whose router
selects it (`selected`). Rows at the insider and towards it are left out.
Per episode, the **attack shift** is attacked minus twin and the **placebo
shift** placebo minus twin; the table gives their mean ± SD over episodes and
the one-sample t.

```bash
uv run python -m wayfinder_ml.insider_signal --seeds 120 --first-seed 100 --dropped-only
```

Conditions: the 2.2 baseline's episodes (seeds 100–219, one central insider
from 20 s, default `TrafficRanges`), kept where the insider withheld data in
the attacked run: 34 blackholes, 19 of 29 grayholes, 14 of 21 selective
forwarders. In the other 17 grayhole and selective-forwarding episodes the
run's routes went around the insider, and their attack shift is exactly zero
in every statistic (the attacked run *is* its twin), which the plain command,
without `--dropped-only`, reports too. No torch.

| statistic | grayhole (19) | selective forwarding (14) | blackhole (34) | placebo, all 67 |
|---|---|---|---|---|
| `tq` | +0.000 ± 0.003 (t +0.2) | +0.001 ± 0.004 (t +0.7) | +0.001 ± 0.019 (t +0.5) | −0.001 ± 0.013 (t −0.9) |
| `link_quality` | +0.000 ± 0.003 (t +0.3) | +0.000 ± 0.003 (t +0.1) | −0.052 ± 0.037 (t −8.2) | +0.000 ± 0.011 (t +0.2) |
| `link_samples` | −0.002 ± 0.004 (t −2.7) | −0.003 ± 0.002 (t −4.8) | −0.059 ± 0.015 (t −23.1) | +0.000 ± 0.006 (t +0.1) |
| `age_ratio` | −0.004 ± 0.013 (t −1.2) | −0.007 ± 0.015 (t −1.6) | +2.695 ± 0.105 (t +149.4) | +0.000 ± 0.019 (t +0.1) |
| `interval` | +0.001 ± 0.004 (t +0.6) | −0.001 ± 0.002 (t −1.6) | +0.004 ± 0.011 (t +2.4) | +0.000 ± 0.005 (t +0.7) |
| `seqno_lag` | −0.000 ± 0.000 (t −1.1) | −0.000 ± 0.000 (t −3.0) | +0.019 ± 0.007 (t +16.2) | −0.000 ± 0.000 (t −0.1) |
| `offered` | +0.000 ± 0.018 (t +0.1) | −0.001 ± 0.005 (t −0.8) | −0.285 ± 0.180 (t −9.2) | +0.011 ± 0.074 (t +1.2) |
| `selected` | −0.004 ± 0.028 (t −0.6) | +0.000 ± 0.012 (t +0.2) | −0.007 ± 0.092 (t −0.5) | −0.008 ± 0.058 (t −1.1) |

- **A grayhole or a selective forwarder that drops data shifts the pooled
  means of what the routers hold almost not at all.** Two statistics separate
  from zero, both tiny. `link_samples` on the link to the insider moves by
  −0.002 to −0.003 of the `log1p(n) / 16` scale (t −2.7 and −4.8): about 4%
  fewer link samples taken from it, the data it no longer forwards. For the
  selective forwarder `seqno_lag` also moves (t −3.0), by under 0.0005 of its
  `/ 255` scale, an eighth of a sequence number. TQ moves by under one step in
  255, link quality not at all, and routers select the insider as often as
  their twins do. So there is no measured basis for expecting a model over
  today's features to separate these insiders, and the recommendation for the
  roadmap is to seek their signal in the data plane (2.1, design 46's delivery
  reports), which these fields can now feed.
- **A blackhole is plain**: its paths go stale (`age_ratio` +2.7, t +149),
  28 points fewer rows still hold one, and the link to it loses quality and
  samples.
- **The test is calibrated.** Pooled over the 67 episodes, no placebo shift
  has |t| above 1.2; per behaviour the largest is 2.0 (blackhole
  `selected`), one cell of 32. The placebo's spread is wider than the attack shift's
  for the data-only insiders because it re-rolls the dice from t = 0 while
  the attack perturbs them only after onset, so it bounds the noise rather
  than matching it; the t-tests read the attack shift against its own spread.
- **What it does not cover:** only the insider's slots are measured. A
  shift in a row's *other* slots (its detours) with the insider's unchanged
  would also be something a model could choose on, and would not show here.
  Nothing in how a data-only insider acts touches its neighbours' OGMs, but
  that is reasoning, not a measurement. And each statistic is a mean pooled
  over every honest router and the 40 s after onset, so it shows that the
  average view does not shift; it does not bound a signal local in time or
  to the routers next to the insider, which pooling dilutes.

### Which relay is it? Pooling the whole mesh's delivery counts

The sections above say a data-only insider's signal has to come from the data
plane. `insider_locate.py` measures how far that signal goes. One source
cannot tell an insider from a poor link, because honest drawn fields lose
plenty too. A whole mesh can: every flow through the insider loses more than
its links explain, and flows over the same links that avoid it do not.

The model has two parts:

1. **`LinkLoss`** learns, on honest meshes, how much a hop loses at each link
   quality the routers report (ten knots, binomial maximum likelihood).
   The knot at quality 0 fits lower than the one at 130 (15% against 63%)
   only because almost no honest hop reports a quality that low, so that
   knot rests on a handful of counts; it is not a claim that dead links
   lose less.
2. **`suspects`** scores each relay by how much better the counts are
   explained if it also withheld a share of what it was handed (a
   log-likelihood ratio). One loss scale is fitted per mesh. The top suspect's
   loss is accounted for before the others are scored, so an honest relay
   sharing its flows is not blamed for it.

It is ten learned numbers and a likelihood, not a neural network, so it
trains in seconds on a CPU. The score comes with the relay's name and an
estimate of the share it drops, which is what an operator would act on.

```bash
uv run python -m wayfinder_ml.insider_locate --field sharp    # about 9 min on 4 cores
uv run python -m wayfinder_ml.insider_locate --field default  # about 7 min
uv run python -m wayfinder_ml.insider_locate --field sharp --fading \
    --fit-seeds 300:330 --calibrate-seeds 340:400 --test-seeds 440:500
```

Conditions: one selective forwarder or grayhole (dropping 20–80%) on the
busiest relay from 40 s, judged on the 60 s after. One to three streams drawn
across the insider and three to eight between random honest radios, 1–5
packets a second each. Curve fitted on honest seeds 300–339, threshold set on
honest seeds 340–439 at 5% false alarms, tested on seeds 440–539, attacked and
honest. `sharp` is `reroute_sweep.py`'s fields (weaker radio, larger square,
steep waterfall); `default` is `FieldRanges()`, with many half-working links.
"Raw loss" ranks relays by the share of packets lost on routes through them.

**Both ends asked what they sent and received** (`counts`), insiders that
withheld at least 20 packets in the minute:

| fields | insider | meshes | model ranks it first | model catches it | honest relay blamed | raw loss ranks it first | raw loss catches it |
|---|---|---|---|---|---|---|---|
| sharp | selective forwarding | 45 | 100% | 100% | 11% | 64% | 80% |
| sharp | grayhole | 39 | 97% | 90% | 3% | 33% | 3% |
| default | selective forwarding | 43 | 100% | 100% | 9% | 79% | 93% |
| default | grayhole | 34 | 97% | 88% | 0% | 50% | 9% |

On the honest twins the model raises an alarm in 7% (sharp) and 8% (default)
of meshes, against the 5% asked for.

**The same runs under weaker evidence**, as ranked first / caught / honest
relay blamed, by the model:

| evidence | sharp, selective | sharp, grayhole | default, selective | default, grayhole | alarm on honest twins |
|---|---|---|---|---|---|
| `counts` | 100 / 100 / 11% | 97 / 90 / 3% | 100 / 100 / 9% | 97 / 88 / 0% | 7%, 8% |
| `counts`, tables polled every 5 s | 91 / 76 / 11% | 87 / 72 / 3% | 88 / 88 / 35% | 88 / 79 / 18% | 8%, 10% |
| `counts`, insider names a false next hop | 87 / 84 / 16% | 51 / 41 / 18% | 72 / 70 / 14% | 79 / 76 / 6% | 7%, 8% |
| `reports` (design 46's source ledger) | 82 / 73 / 24% | 82 / 69 / 13% | 88 / 81 / 44% | 68 / 79 / 38% | 3%, 5% |
| `reports, corrected` (a late report may correct a timeout) | 91 / 93 / 31% | 92 / 79 / 13% | 84 / 98 / 63% | 79 / 91 / 47% | 5%, 16% |
| `reports, running count` (each report also carries a total received) | 89 / 89 / 24% | 90 / 82 / 8% | 91 / 95 / 42% | 82 / 91 / 32% | 1%, 14% |

These tables predate a week of router and sim changes, design 46's timeout going from
two report periods to four (wf-qn7w), and wf-c02w: they drew whether a report
arrives from the noiseless map, so too many did. The first two commands above
on `main` at 4525a5c6 with that fixed, as ranked first / caught / honest relay
blamed:

| evidence | sharp, selective | sharp, grayhole | default, selective | default, grayhole | alarm on honest twins |
|---|---|---|---|---|---|
| `counts` | 100 / 100 / 26% | 95 / 95 / 14% | 100 / 100 / 27% | 98 / 95 / 18% | 6%, 9% |
| `reports` | 96 / 98 / 48% | 91 / 93 / 39% | 94 / 100 / 67% | 95 / 95 / 60% | 3%, 10% |
| `reports, corrected` | 96 / 98 / 56% | 93 / 93 / 39% | 96 / 100 / 48% | 98 / 98 / 50% | 6%, 7% |
| `reports, running count` | 100 / 100 / 60% | 95 / 95 / 32% | 98 / 100 / 54% | 98 / 95 / 40% | 9%, 12% |

`counts` still blames far fewer honest relays than `reports`, though more than
it did above. Against a selective forwarder, both changes to the reports blame
fewer honest relays than `reports` on default fields and more on sharp ones. The noise matters only to the three `reports` rows: drawn
without it, the same runs blame an honest relay in 57–77% of attacked meshes
under `reports` instead of 39–67%. The bullets below are about the older tables.

- **A grayhole can be found.** It is the insider that "looks like a bad
  radio", and raw loss catches 4 of the 73. The model catches 65.
- **Ask both ends.** Under `reports` a lost delivery report reads as lost
  data, and it is charged to the forward path. That is design 46 §4.2's
  report-path limit, and it blames an honest relay in 13–44% of attacked
  meshes. Counts read from both ends have no such error. wf-cnt2 asks whether
  the router should expose them.
- **Neither change to the reports replaces that.** Design 46 §3.4 judges a
  packet once, so one that timed out stays lost even when a later report shows
  it arrived. Two changes were tried: a late report may correct a timeout, or
  each report also carries a running total. On sharp fields, where the alarm
  holds at 5% and 1% of honest meshes, both rank the insider first and catch
  it more often than `reports`. But they blame an honest relay in 8–31% of
  attacked meshes, against 3–11% under `counts`. On default fields they alarm
  on 16% and 14% of honest meshes against the 5% asked for, so their higher
  catch rate there comes from a looser threshold, not better evidence. Ranked
  first, which needs no threshold, moves from 88% to 84% and 91% for selective
  forwarding, and from 68% to 79% and 82% for grayholes.
- **That rests on how reports are lost here.** A report is lost on each hop
  with that link's per-frame chance, is never resent, and is always dropped by
  the insider once it turns. Neither change can bring back a report the
  insider drops, and that is why both still blame honest relays. This is a
  result under that loss model, not a property of design 46 in general. A
  report that is resent, or that takes a path around the insider, was not
  tried.
- **An insider that lies in its own answers costs up to half the grayholes.**
  It cannot leave the route, because an honest neighbour's table puts it
  there, nor call its own links poor, because the other end's reading wins.
  Naming a false next hop does work: the packets' real links are then
  misread, and the named neighbour shares the blame.
- **An insider that carries little traffic is not found.** Where it withheld
  under 20 packets (16 sharp and 23 default meshes) the model caught 6% and
  13%.

What this does not cover:

- **No node can be asked for these counts yet.** Design 46 is accepted and
  being built. This is a simulator result that says what the counts would buy.
- **The counts themselves are trusted.** Without design 46 §3.1's end-to-end
  tag an insider can forward junk in place of the data and keep the receiver's
  count up. The sources and destinations here are all honest.
- **One insider at a time**, not two shielding each other, and it either drops
  steadily or not at all. An insider that turns its dropping on and off was
  not tried.
- **The tables above have per-frame noise only.** A shadow that lasts makes an
  honest relay lose packets for as long as it stands there, which looks more
  like a grayhole. `--fading` adds that (`FadingRanges()`, with
  `noise_sigma_db` narrowed to 0.5–1.5 dB). The third command above gives, as
  ranked first / caught / honest relay blamed:

  | evidence | selective (28 meshes) | grayhole (24 meshes) | alarm on 60 honest twins |
  |---|---|---|---|
  | `counts` | 100 / 86 / 4% | 88 / 67 / 0% | 3% |
  | `counts`, tables polled every 5 s | 86 / 64 / 4% | 75 / 25 / 0% | 0% |
  | `counts`, insider names a false next hop | 93 / 64 / 4% | 62 / 42 / 0% | 3% |
  | `reports` | 86 / 75 / 25% | 83 / 67 / 21% | 12% |
  | `reports, corrected` | 93 / 75 / 18% | 71 / 71 / 21% | 10% |
  | `reports, running count` | 89 / 82 / 21% | 79 / 67 / 21% | 10% |

  Under `counts` raw loss catches 25% and 0%. The ranking holds up better than
  the alarm: honest meshes now score higher, so the threshold has to be
  higher too.

### What the delivery reports add

Schema version 6 gives the model two columns that do not come from adverts:
`delivery`, the share of this node's own data for the destination that arrived
through a candidate, and `delivery_judged`, how many frames that rests on.
Both are read from the router's own ledger (design 46). `delivery_baseline.py`
measures what they add.

```bash
uv run python -m wayfinder_ml.delivery_baseline --jobs 3 --seeds 300 --train-seeds 200
uv run python -m wayfinder_ml.delivery_baseline --jobs 3 --seeds 300 --train-seeds 200 \
    --first-seed 1000 --train-seed 1
```

Conditions: `draw_field`'s fields on an open mesh, one central insider from
20 s, 4 to 12 streams of 2 to 5 packets a second drawn across it from 10 s,
every radio tracking its data, sampled every 1 s from 15 to 80 s. Each run
trains on 200 fields and holds out 100. Only rows whose router has a delivery
ratio for some candidate are used, about 450 a field. "Rule" is `argmax(tq)`
with the TQ of a hop scaled by its ratio once 16 frames are judged and under
half arrived. Labels at schema version 7, on `main` at 4525a5c6. "Delivers" is the oracle's price of the picked path, averaged
per field. Intervals are 95%, over fields. First run / second run:

| insider | held out | `argmax(tq)` delivers | rule | model, adverts only | model, with delivery | delivery columns add |
|---|---|---|---|---|---|---|
| selective forwarding | 25 / 23 | 65.5 / 59.0% | 76.0 / 71.3% | 69.9 / 68.0% | 77.7 / 76.4% | +7.8 [+4.4, +11.6] / +8.4 [+5.5, +11.7] |
| grayhole | 22 / 18 | 74.1 / 73.2% | 76.1 / 74.2% | 77.0 / 76.0% | 79.3 / 78.1% | +2.3 [+0.7, +5.0] / +2.1 [+1.0, +3.4] |
| blackhole | 24 / 30 | 78.8 / 81.1% | 78.8 / 80.9% | 82.2 / 84.3% | 82.1 / 84.3% | −0.0 [−0.1, +0.0] / +0.0 [−0.1, +0.1] |
| delaying | 29 / 29 | 81.8 / 79.8% | 81.7 / 79.7% | 84.8 / 83.7% | 84.8 / 83.7% | +0.0 [−0.0, +0.0] / −0.0 [−0.0, +0.0] |
| all | 100 / 100 | 75.3 / 74.2% | 78.4 / 77.1% | 78.7 / 78.9% | 81.2 / 81.2% | +2.4 [+1.3, +3.7] / +2.3 [+1.4, +3.5] |

- **The columns carry the signal the adverts lack.** On the rows a selective
  forwarder moved, the model is misled on 36.5% and 34.5% with them, against
  68.7% and 65.5% without. For a blackhole, whose adverts stop too, and
  for a delaying insider, which drops nothing, they add nothing.
- **With the columns, the model is still misled more often than today's
  router.** On the rows an insider moved, first run / second run:

  | insider | `argmax(tq)` misled | model, with delivery, misled | `argmax(tq)` right | model, with delivery, right |
  |---|---|---|---|---|
  | selective forwarding | 34.8 / 29.5% | 36.5 / 34.5% | 31.7 / 20.9% | 37.9 / 37.8% |
  | grayhole | 30.4 / 18.2% | 58.9 / 49.3% | 33.1 / 43.2% | 23.9 / 27.7% |
  | blackhole | 36.1 / 44.0% | 53.6 / 67.9% | 22.3 / 29.7% | 35.6 / 20.1% |
  | all | 33.0 / 25.5% | 46.7 / 41.7% | 31.8 / 30.2% | 32.0 / 33.1% |

  A delaying insider moved no rows. For a grayhole the model is also right
  less often than `argmax(tq)` in both runs, and for a blackhole in the second.
  It still scores higher on "delivers" because about 89% of all rows are ones
  no attack moved, and there it is right on 69.4 / 68.9% against 31.0 / 26.4%.
- **The model is still misled more often than the rule** (13.6% and 11.2% for a
  selective forwarder). It comes out ahead over all fields, by 2.8 and 4.1
  points, because it picks better on the rows no attack touched. Against
  selective forwarding alone its lead over the rule is +1.7 [−0.8, +4.1] and
  +5.2 [+3.1, +7.5], so the first run does not show one.
- **This score is not what a mesh delivers.** It assumes every later hop routes
  as the oracle would, and its rows come from routers that kept using the
  insider. In a running mesh the columns' gain holds, but the model does not
  beat the rule against a selective forwarder or a grayhole ("The delivery
  reports in a running mesh", below).
- **Only a source has this signal.** A relay forwarding someone else's data has
  no ratio for it, and neither does a path the source has not used. On a mesh
  that tracks nothing both columns are constant, which includes everything
  `wayfinder-ml generate` writes today: no scenario builder it loads turns
  tracking on.

### The delivery reports in a running mesh

The same policies, now choosing next hops in a running simulated mesh, scored
by the packets that arrive (wf-pwgl). Like the first live experiment, **its code
is not on `main`**, because it needs a router hook that no node uses. It is on
the branch `agent/ml/steering-delivery` (`40284ec3`):

```bash
uv run python -m wayfinder_ml.delivery_steering --jobs 4 --train-seeds 100:300 \
    --test-seeds 2000:2040 --models data/m0 --runs data/m0/runs.pkl
uv run python -m wayfinder_ml.delivery_steering --jobs 4 --train-seeds 1000:1200 \
    --train-seed 1 --test-seeds 3000:3040 --models data/m1 --runs data/m1/runs.pkl \
    --policies router tq rule "rule, every row" "adverts model" \
        "delivery model" "delivery model, failing rows" \
    --behaviours selective_forwarding honest
```

Conditions: fields, streams and training as above, run to 240 s, 220 s after the
insider turns. A policy steers only a source, and only towards a destination
with a judged hop; every other choice is the router's. On those rows the hook
pins the pick, refreshed every 250 ms, and the router's own hold on its current
hop does not apply. **The policies do not all pin the same rows:** a model and
"TQ" pin every judged row, "rule" only those where a hop is failing. "TQ" is
`argmax(tq)`, applied from outside: what the steering itself does. Each field runs once per policy on the same radios,
streams and OGM schedule. The figures are the share of packets sent from 80 to
238 s that arrived, averaged per field, with 95% intervals over fields.

First run (40 fields), as the change from the router:

| insider | router | TQ | rule | model, adverts only | model, with delivery | delivery columns add |
|---|---|---|---|---|---|---|
| selective forwarding | 60.1% | +3.2 [+1.1, +5.6] | +7.9 [+5.0, +10.9] | −0.9 [−2.1, +0.4] | +7.0 [+4.5, +9.7] | +7.9 [+5.5, +10.3] |
| grayhole | 71.7% | +0.5 [−0.7, +1.7] | +2.3 [+1.0, +3.8] | −0.3 [−1.1, +0.5] | +2.3 [+1.2, +3.6] | +2.6 [+1.5, +3.8] |
| blackhole | 81.6% | −1.8 [−2.8, −1.0] | −0.5 [−1.0, −0.1] | +0.6 [+0.1, +1.0] | +0.5 [+0.2, +0.9] | −0.1 [−0.3, +0.1] |
| none | 83.6% | −2.3 [−3.4, −1.3] | −0.5 [−1.0, −0.1] | +0.5 [+0.2, +0.7] | +0.6 [+0.3, +1.0] | +0.2 [−0.1, +0.5] |

Second run (other training fields and seed, 40 other fields):

| insider | router | TQ | rule | model, adverts only | model, with delivery | delivery columns add |
|---|---|---|---|---|---|---|
| selective forwarding | 53.6% | +2.2 [+0.6, +4.0] | +11.8 [+7.9, +16.0] | +2.1 [−0.5, +5.0] | +9.4 [+5.8, +13.6] | +7.4 [+4.8, +10.1] |
| none | 82.5% | not run | −0.2 [−0.5, +0.0] | +0.7 [+0.5, +1.0] | +0.6 [+0.3, +0.9] | −0.1 [−0.3, +0.0] |

The model with the columns minus the rule, against a selective forwarder, with
both pinning the same rows and as in the tables above:

| rows pinned | first run, 20 to 80 s | first run, 80 to 238 s | second run, 20 to 80 s | second run, 80 to 238 s |
|---|---|---|---|---|
| both: rows with a failing hop | −4.7 [−7.2, −2.4] | −3.0 [−5.1, −1.2] | −3.3 [−5.4, −1.4] | −3.6 [−5.4, −2.0] |
| both: every judged row | −6.7 [−9.7, −4.0] | −2.1 [−4.9, +0.2] | −4.7 [−7.3, −2.4] | −2.7 [−4.7, −0.8] |
| model every judged row, rule failing rows | −5.0 [−7.3, −2.8] | −0.9 [−3.2, +1.0] | −2.1 [−4.8, +0.2] | −2.3 [−4.3, −0.6] |

- **The delivery columns are worth 7 to 8 points against a selective forwarder
  in a running mesh too**, and 2.6 against a grayhole. Without them the model
  does not measurably beat today's router against either.
- **A model is not needed for that gain.** Against a selective forwarder the
  model with the columns is behind the rule when both pin the same rows: by 2.1
  to 3.6 points after 80 s, resolved in three of the four comparisons, and by
  3.3 to 6.7 before. Steering more rows does not explain it: there, pinning
  every judged row gains the rule 1.2 [+0.3, +2.2] and 0.4 [−0.4, +1.1] points
  after 80 s, and the model 2.1 [+0.8, +3.4] and 1.3 [−0.0, +2.8]. Against a
  grayhole model and rule are level after 80 s (−0.0 [−1.1, +1.0]) and the
  model is behind before (−1.8 [−3.5, −0.2]), measured only with the model
  pinning more rows. There steering by TQ costs nothing measurable.
- **What the model adds is about 0.6 points on honest fields**, where the rule
  costs 0.2 to 0.5. The adverts alone give it that.
- **Most traffic stays off the insider after its ratio has faded.** Against the
  selective forwarder, the share of packets handed to the insider under the
  model with the columns is 20 to 21% in every 20 s from 80 s on in the first
  run (the router: 28 to 32%). In the second it falls to 20%, then rises to 24%
  by the end, while the router's stays at 32 to 34% after 100 s. Choosing by
  the label itself still hands it 15.7% in the first run: for some packets the
  routers hold nothing better.
- **Flows that leave the insider mostly come back, under every policy.** Against
  the selective forwarder, 81 to 88% of the times a flow had kept off it for 5 s
  or more, it later crossed it again (the router: 87% in both runs).
- **A better choice at the source could still win something.** Choosing by the
  label delivers 3.3 points [+1.4, +5.1] more than the rule in the first run
  (+11.2 [+8.2, +14.2] against +7.9), and 2.1 [−0.2, +4.2] more than the rule
  pinning the same rows as the label.
- **What this does not cover.** This rule scales a failing hop's TQ. The
  routing-engineer's proposal in #621 ranks it below every usable hop, which
  is a different rule. The fields are open meshes with one insider that does not
  attack the reports themselves. A delaying insider was not run, and the
  grayhole and blackhole have one pair of trained models. Every figure is
  under this hook, whose own effect depends on the field: `argmax(tq)` applied
  through it gains 2.2 to 3.2 points against a selective forwarder and loses
  2.3 on honest fields. The comparison on the same rows was made only
  against a selective forwarder.

## Status

The chain works end to end: a real simulation of real routers produces valid,
labelled training rows, and a model trains on them and beats the baseline.
`tests/test_end_to_end.py` asserts exactly that, and is the test that would
catch the two halves drifting apart.

`wayfinder-ml generate` sweeps a scenario over time and writes the shards, so
the command is wired end to end.

Still to do before this is a pipeline rather than a skeleton:

- **Scenario randomization**, partly done. `sim/scenarios/random_field.py`
  draws node count, placement, mobility and channel parameters from its seed
  (`wayfinder_sim.randomise`), so `--episodes 50` over it is fifty topologies.
  Attacker placement is drawn too: `random_field.py:build_attacked_simulation`
  captures one radio per episode, on the same field the clean builder draws
  for that seed, and its labels avoid the insider from its onset (see "On
  attacked fields" above). Still fixed: terrain and a contended medium.
- **Rust inference.** No `ort` integration yet — nothing consumes the exported
  ONNX on a node, and none should yet: steering a live mesh with the model
  delivers more on faded fields ("Steering a live mesh"), and by about 0.6 points
  on honest ones where it steers only sources ("The delivery reports in a running
  mesh"). Against insiders a hand-written rule does as well. The router has no
  hook for a policy.
- **The link model inside the router.** Estimating each link's delivery
  delivers more on every kind of field, and more than scoring next hops ("Steering a live
  mesh"), so far with one program combining the nodes' estimates. Design 59
  says how it goes into the router and what it has to beat there (wf-lk59).
