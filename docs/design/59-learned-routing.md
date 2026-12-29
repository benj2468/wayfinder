# Design: a learned router that knows its links, not just its candidates

**Status:** Accepted; stage 1 and stage 2 are **not built** (§10). Inside the
router the learned estimate passes §4's second test only by its letter: on
fresh fields it beats design 41's echo ratio where every node moves and nowhere
else, a formula on signal quality alone does as well there, and on contended
Wi-Fi it fails §4's shipping test. Design 41 stays as it is. Nothing learned runs inside a router.

**Scope:** `ml/` (model, training, measurement). `effective_tq` in
`libs/batman` was stage 1's place and is not changed (§10). No change yet to the router, any board image or the wire
format. §3.3 would add a TVLV if it is ever reached, and needs its own design
then.

## 1. Motivation

The existing model (`NextHopScorer`) scores a node's four candidate next hops
from that node's own table. Offline it agrees with a perfectly informed
oracle on 75% of choices, where `argmax(tq)` agrees on 58%. Steering a live
simulated mesh, it delivers **no more than today's router** unless links have
lasting fades (*faded*, design 57), and there it gets a third of what is
available. 40 fields of each kind from the selection set (seeds 1000–1039,
on which every variant was compared), change in points of packets delivered
(95% interval); `ml/README.md` on `agent/ml/steering-experiment` has every
table:

| | default | deep (3–7 hops) | mobile | faded |
|---|---|---|---|---|
| today's router, delivered | 85.9% | 50.2% | 88.6% | 79.0% |
| model | +0.0 (−0.7 to +0.8) | +0.3 (−0.7 to +1.4) | −0.6 (−1.4 to +0.1) | +1.6 (+0.9 to +2.3) |
| design 41's rule, told each link's true delivery | +1.7 (+1.0 to +2.3) | +5.1 (+4.1 to +6.3) | +1.5 (+0.8 to +2.2) | +4.5 (+3.4 to +5.8) |
| the best paths the routers hold | +1.7 (+1.0 to +2.4) | +5.7 (+4.6 to +6.8) | +1.8 (+1.1 to +2.6) | +4.8 (+3.5 to +6.2) |
| **a small model that learns each link's delivery** (§3.2) | **+1.2** (+0.6 to +1.9) | **+4.8** (+3.8 to +5.8) | **+0.7** (+0.2 to +1.2) | **+3.3** (+2.5 to +4.2) |
| the best path the radios allow | +4.8 | +10.3 | +5.2 | +9.6 |

Those are selection-set figures. On fresh fields (seeds 2000–2039, which no
choice was made on), on the router after #500 (design 34), the link model
gains +1.3 (+0.5 to
+2.2), +4.9 (+3.7 to +6.1), +1.2 (+0.6 to +1.8) and +4.7 (+3.6 to +5.8), of a
possible +2.6, +6.6, +2.4 and +7.1.

So the obvious next step, a bigger network on the same job, is the wrong one:

- **What is missing is an input.** A node's table says how strong the frames
  that arrived were, not how many did not. A rule with one multiplication
  reaches the re-ranking ceiling once it has that number. A 1,249-parameter
  network that estimates the number from what the node already hears gets
  40% to 85% of the way there.
- **Picks have to agree along a path.** A scorer that is right 75% of the
  time at each node sends packets back and forth (up to 4.6% looped, against
  0.1%). Whatever is learned has to be a quantity the next node can build on,
  the way TQ is, not a private preference.
- **There is a second gap of similar size** between the best held path and
  the best possible one. No re-ranking reaches it: no router holds that path.

## 2. Goals and non-goals

Goals:

- Deliver measurably more than **design 41**, not than today's router. Design
  41 is accepted, costs four bytes per interface, and a prototype of it gained
  3.7 points live (design 41 §4). A model that only beats today's router is
  not worth its weight.
- Every node runs the same small network on what it can observe. No central
  controller, no positions, no map.
- A bad model costs a worse path, never a dropped or unauthenticated one.

Non-goals:

- Running on a board. The first target is a Linux node (Jetson); §3.2 is
  small enough that a board is plausible later.
- Detecting compromised nodes (wf-10, PR 486). A relay that lies about its
  links is §5's business only as far as this design adds a new lie.

## 3. Design

### 3.1 No hook for a policy in the router

The experiment of §1 steered through a hook, `prefer_next_hop`, that puts one
next hop ahead of every other usable path. It stays on the branch. Stage 1
does not need it: a learned link estimate belongs inside `effective_tq`, where
design 41 puts its ratio. On `main` it was only usable behind a Cargo feature,
since it adds about eight bytes to every originator record, and with that
feature on only for the simulator, the simulator would run a different router
from the boards.

### 3.2 Stage 1: learn each link's delivery

One network, run per neighbour, one output: the probability that a frame sent
to that neighbour now arrives.

**Measured on the branch** (`link_delivery`, `train.links`, the `learned link`
policy of `steering_baseline`): an MLP of 32–32 units, 1,249 parameters, over four
numbers a node already holds or can count: the link's signal quality, the
share of the neighbour's last ~32 OGMs that arrived, how many that share is
out of, and how many frames the quality averages. On the training fields its
estimate is off by 0.044 on average, where the count alone is off by 0.136,
because a count over a few dozen OGMs is slow and coarse. Steering by the
count alone gains nothing (−0.7, +0.7, −3.9 and +0.6 points).

It held up on faded fields, which it never saw in training: +3.3 points of a
possible 4.8.

**What that measurement leaves out.** The estimates are combined along paths
by one program that sees every node's at once. On real nodes they travel in
the OGMs, one hop a round, so a moving mesh acts on older ones. And the count
is of what the neighbour's OGMs do on their way *to* us, taken to stand for
the other direction, which holds in the simulator and not always on air.

**In the router.** Two changes close those gaps:

- **Evidence** comes from design 41's echo bits, which see both directions,
  instead of the one-way count.
- **Use** is `effective_tq = last_tq * p`, in place of design 41's
  `sqrt(echoed / window)`, with `p` clamped to `[1/256, 1]`. TQ then carries
  the learned deliveries along the path, hop by hop, exactly as it would carry
  design 41's. Nothing new goes on the air, and learned and unlearned nodes
  mix.

That last point is what makes this more than a per-node model: each node's
estimate is combined with the one its neighbour already advertised, which is
message passing over the mesh with a one-byte message.

**If history turns out to matter** (fast fades, bursts of contention), the
MLP becomes a `GRUCell` of 16 units stepped once per own OGM: 1,217 parameters
with seven inputs (the echo bit, numbers skipped, signal quality, time since
the last frame, the interface's loss over all neighbours, its `LinkSpeed`,
samples) and 64 bytes of state per link.

### 3.3 Stage 2: a neighbourhood model

Only if stage 1 leaves a gap that is not the candidate set's. The one-byte
message becomes a learned vector.

- **Message:** 8 signed bytes per originator, carried in the OGM in place of
  nothing (a new TVLV: 12 bytes with its header) and rewritten at every hop,
  like TQ. On a shared segment of `N` nodes that is `12 N²` bytes per Trickle
  round, so it is for Wi-Fi-class links. A LoRa link would leave it out and
  fall back to stage 1.
- **Update at a node, per candidate path:** the neighbour's message for that
  destination (8), stage 1's link state (16, the recurrent form) and four
  scalars (last TQ, age against interval, candidates held, neighbour count)
  go through an MLP of 32–32 units to a value and the next message. With the link GRU that is about
  3,500 parameters.
- **Selection:** the highest value, through the same gates as today. The value
  is `-ln(delivery to the destination)`, and it has to rise by at least a
  fixed step per hop, so that a path through a node always costs more than
  that node's own and two nodes cannot each prefer the other.
- **What it could do that stage 1 cannot:** tell two paths of equal product
  apart by how sure they are, and see that two candidates share a bad link
  further on.

Which paths a node keeps at all is design 43's job (path slot admission,
`implemented/43-path-slot-admission.md`). If the measured gap is mostly there, a learned
value is a better admission rule before it is a better ranking.

### 3.4 Training

Trained centrally on the simulator's truth, run on each node with local
evidence only.

1. **Stage 1, supervised.** Per link and instant, cross-entropy against
   `Simulation.average_delivery` (`train.links.fit_links`, on
   `agent/ml/steering-experiment`). The label is exact
   and every link has one, so data is cheap: 120 fields gave 1.05 M rows.
2. **Rounds on its own states.** Steer training fields with the current
   model, add those rows, refit. Three rounds, or until held-out delivery
   stops moving. A model that changes routes changes what it sees.
3. **Stage 2, through the path.** Unroll the flood: replay one recorded
   round of OGMs over the graph and backpropagate through up to eight hops.
   The loss is the delivery lost by a softmax over each node's candidates,
   priced over the paths the routers hold (`generate.held_graphs`, and the
   `regret` objective of `train.loop` on `agent/ml/steering-experiment`),
   plus stage 1's loss.

**Fields.** Half with fading that lasts (design 57, PR 485) and half without,
over the first three kinds of field above, with data traffic on them, plus
contention (design 56) for a quarter. Training seeds 0–999, model selection
1000–1039 (§1's table is from those; `ml/README.md` on
`agent/ml/steering-experiment` has the link model on 2000–2039, now read too), final figures 3000–3039, read once. Those have
been read once already, for the link model, the ceiling and design 41 during
the review of PR 497 (`ml/README.md` on `agent/ml/steering-experiment`). The next model's final figures need
fresh seeds, 4000–4039.

**Compute.** Producing the data is simulator time on CPU cores, not GPU time.
Both training rounds for this doc (2.2 M rows, three models) and the data
behind them took seven minutes on four cores, and the link model under three.
Stage 1 needs no GPU. Stage 2's unrolled graphs are the first job where a
rented GPU would save real time; the split at `shards.py` already lets it run on one.
**Nothing here needs RunPod until stage 2, and it is not to be used without
Ben's yes.**

## 4. What decides each stage

Measured with `steering_baseline` (on the branch), 40 or more held-out fields of each kind,
paired by field, with and without fading:

| step | go if | result |
|---|---|---|
| Stage 1 is worth trying in the router | the learned estimate, combined centrally, beats today's router with the 95% interval above zero on every kind of field | **Met** (§1) |
| Stage 1 is worth keeping there | inside the router, it beats design 41's echo ratio with the interval above zero on at least one kind of field and below zero on none | Met by its letter (mobile only), not kept (§10) |
| Stage 2 is worth training | the best held path still beats stage 1 by more than 1 point | Dropped with stage 1 (§10) |
| Either is worth shipping | loops stay under 0.1% of packets, and sends per packet within 10% of design 41's | Stage 1 fails on contended Wi-Fi (§10) |

If stage 1 fails the second test, the answer is design 41 as accepted, and
that is a good outcome: the simulator will have shown a counter is enough.

## 5. Edge cases and security

- **No history.** Until design 41 has a ratio for a neighbour, `p` is 1 and
  the node ranks as today: "unknown, not bad".
- **A model that is wrong everywhere** scales TQs badly and picks worse held
  paths. The gates in `select_path` are untouched.
- **Loops.** `p ≤ 1` only lowers an advertised TQ, so design 29's clamp holds
  as it does for design 41, whose order after design 34 applies here too.
  Stage 2 replaces that number, so it must state its own loop argument before it is built.
- **A lying neighbour** can already advertise any TQ. Stage 1 adds one lie,
  echoing what it did not hear, which design 41 §6 covers. Stage 2's vector
  is opaque, so a compromised member could push others around in ways nobody
  can read off the message; that is a cost to weigh before stage 2.
- **Radios unlike the training ones.** Falls back on the counter if the
  estimate and the echo ratio disagree by more than the counter's own error
  for 16 emissions in a row. Raised as an alarm.

## 6. Observability

The estimate per neighbour next to the counted echo ratio, over the
management API (the `add-metric` path), so an operator can see when the model
and the count disagree.

## 7. Alternatives considered

- **A bigger scorer over the same table.** §1: the ceiling is an input away,
  not a layer away.
- **Reinforcement learning on delivery.** Slow and noisy, and unnecessary
  while the simulator can hand out the exact answer.
- **A central model that sees the whole mesh.** Needs the network to work in
  order to route it, and one node to be up.
- **Forecasting links from motion.** Measured and shelved: reading the present
  is the bigger gap (`ml/README.md`, wf-u1k6).

## 8. Open decisions

1. **Build design 41 in the router first?** Recommended: yes. It is accepted
   (wf-227), it is the baseline stage 1 has to beat, and its echo bits are
   stage 1's evidence. It belongs to the routing-engineer.
2. **Where stage 1 runs.** *Superseded by §10: stage 1 is not built.* Was
   recommended: Rust, hand-written `f32` matrix products, no ONNX runtime.
   About 1,200 weights do not justify one.

## 9. File map

- `libs/batman/src/engine.rs`: `effective_tq`, stage 1's place.
- `libs/batman/src/symmetry.rs`: the echo evidence.
- `ml/src/wayfinder_ml/generate.py`: `held_graphs`, the labels.
- On `agent/ml/steering-experiment`: `steering.py`, `steering_baseline.py`
  (the live test), `link_delivery.py` and `train/links.py` (stage 1 as
  measured).

## 10. Result: stage 1 inside the router (wf-lk59)

**Setup.** Each simulated node estimates its own links from its own evidence:
§3.2's four numbers plus the echo ratio, whether it is known and how full its
window is. Four times a second the estimate replaces the root of the echo ratio
in that node's `effective_tq`, so it travels in the OGMs, a round per hop, as
on real nodes. The router is today's (designs 34 and 41) with wf-l00p's rule
(PR 514, not merged when this was measured). Trained on seeds 0–39 of the
default, deep and mobile fields (1.14 M rows). Simulator only, no real radios.

Script: `ml/src/wayfinder_ml/link_in_router.py` on
`agent/ml/steering-experiment` (`4ff953fd`), with `wayfinder_py` rebuilt from
that branch. After training, each block below is one command:

```bash
alias lir='python -m wayfinder_ml.link_in_router'
lir train --models M --seeds 0:40
P="--policies router learned linear quality"
lir run --models M --seeds 4000:4040 $P                                # fresh fields
lir run --models M --seeds 1000:1040 $P truth                          # selection fields
lir run --models M --seeds 1000:1040 --policies router learned --fields wifi-deep wifi-mobile
lir run --models M --seeds 1000:1040 --policies router learned linear --fields deep mobile --reads-db 6
lir run --models M --seeds 1000:1040 --policies router learned linear --fields deep mobile --reads-db -6
```

Retraining from scratch and re-running 92 of the episodes gave the same
figures, except in four of the *seven weights* ones: that solver depends on the
number of threads, which moves a weight by up to 0.004 and those four fields by
0.2 to 1.7 points.

Four estimates: the *network* (`learned`, 32–32 units), *seven weights*
(`linear`, a logistic regression on the same evidence), *signal only*
(`quality`, a logistic curve of signal quality) and, on the selection fields,
the *truth*, each link's real delivery. Change in points of packets
delivered against the counted echo ratio (`router`), 40 fields each, 95%
paired-bootstrap interval:

| | default | deep | mobile | faded |
|---|---|---|---|---|
| **Fresh fields** (seeds 4000–4039, read once) | | | | |
| echo ratio, delivered | 81.7% | 50.1% | 84.8% | 74.1% |
| network | +0.1 (−0.8 to +0.7) | +0.1 (−0.8 to +1.1) | **+1.3** (+0.6 to +2.1) | +0.3 (−0.4 to +0.9) |
| seven weights | +0.3 (−0.2 to +0.8) | −0.8 (−1.7 to +0.1) | **+1.7** (+1.0 to +2.4) | +0.2 (−0.5 to +1.0) |
| signal only | +0.1 (−0.4 to +0.6) | −0.5 (−1.7 to +0.7) | **+1.8** (+1.1 to +2.6) | **+0.7** (+0.1 to +1.3) |
| **Selection fields** (seeds 1000–1039) | | | | |
| network | +0.3 (−0.2 to +0.7) | +1.3 (+0.3 to +2.3) | +1.6 (+0.7 to +2.6) | +0.9 (+0.2 to +1.5) |
| seven weights | +0.3 (−0.0 to +0.7) | +1.4 (+0.5 to +2.3) | +1.7 (+1.0 to +2.7) | +1.0 (+0.5 to +1.6) |
| signal only | +0.4 (+0.1 to +0.7) | +0.5 (−0.4 to +1.5) | +1.8 (+1.0 to +2.6) | +0.8 (+0.2 to +1.4) |
| truth | +0.5 (+0.1 to +1.0) | +2.0 (+1.0 to +3.0) | +2.0 (+1.3 to +2.8) | +1.8 (+1.1 to +2.5) |

The selection fields were the ones looked at while the model was tuned, so the
fresh row is the result; on deep fields the gain falls from +1.3 there to +0.1.

**Why not build it, though it passes.** §4 asks for the interval above zero on
at least one kind of field and below zero on none. The network meets that, on
mobile fields only. But:

- **It fails the shipping test on busy Wi-Fi with retries** (design 56). On
  deep fields it delivers +1.1 points (+0.3 to +1.9), but loops go from 0.17%
  to 0.62% of packets and sends per packet up 14%, where §4's limits are 0.1%
  and 10%. (The echo ratio is over the loop limit there too; wf-w1f1.) Seeds 1000–1039.
- **There is little left to gain.** Even the truth adds 0.5 to 2.0 points.
  Section 1's larger gains were over a router without design 41, with all the
  estimates combined in one place.
- **It takes no network.** On moving fields, the one place the network gains on
  fresh fields, one curve on signal quality does as well.
- **That curve is the simulator's own.** Here signal quality almost determines
  delivery: `sim/src/wayfinder_sim/channel.py:200-209` makes quality a straight
  line in RSSI and delivery a logistic of the same RSSI, up to 1.5 dB of
  per-frame noise. Real radios read RSSI differently by chip and driver. When
  every radio *reports* 6 dB more than it receives, with the links and the
  trained models unchanged, the network's gain on mobile fields (seeds
  1000–1039) falls from +1.6 to +0.3 (−0.2 to +0.9). At 6 dB less it is +1.2
  (+0.7 to +1.9), and on deep fields the change is −0.7 (−1.7 to +0.4) with
  loops up from 0.03% to 0.25% of packets.

An echo count has none of these problems. It measures delivery directly and
needs no calibration.

**Decision.** Stage 1 is not built, and design 41 stays as accepted. The
alternative, building it because §4's second test is met as written, would put
a model in every router for +1.3 points on one kind of field, which a one-line
formula also gets, and a shipping-test failure on another. Ben accepted §4, so this is his to confirm.

**Stage 2 is dropped with it.** Its gate (§4) measured it against stage 1,
which now does not exist, and its own cost, a TVLV and a neighbourhood model,
is larger. Restated against design 41, the truth row above bounds what *any*
better link estimate can add here (0.5 to 2.0 points), and stage 2 would have
to clear §4's shipping test on contended Wi-Fi where stage 1 did not. Reopen
it only with a measurement that a held path's information beats design 41 by
more than 1 point on fresh fields and passes that test, or with recordings from
real radios (wf-tru5) that show signal predicting delivery on radios the model
was not fitted to.

**What it did show.** Counting is slow when nodes move: a ratio over 16 OGMs
describes where a neighbour was, and that is where the network gained. Signal
strength changes at once. Using its *change* rather than its value would not
depend on how a radio scales it; wf-m0vq has that lead.
