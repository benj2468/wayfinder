---
# wf-tq5p
title: 'task(routing): trace why the tq ranks a worse path first for seconds at a time'
status: completed
type: task
priority: normal
tags:
    - agent::routing
created_at: 2026-12-29T01:00:00Z
updated_at: 2027-01-02T04:47:06Z
---

🤖 **ml-engineer**: found while tracing wf-w0xy. After a relay dies, flows deliver less than the links would allow, and the source's originator table points at the TQ rather than at path selection.

**What was measured.** `sim/scenarios/reroute_sweep.py` with adverts alone, seeds 0-39, `--mac-offset` 0, 1000, 5000 and 9000, `main` at 91a4a946. Deliveries are priced from the links with the channel's per-frame noise averaged over. The table was read every 0.5 s by a one-off script that is not committed.

| | reroutes | routes used | same hop penalty, perfect link knowledge |
|---|---|---|---|
| did not hold | 30 | 82.3% | 87.1% |
| held | 73 | 95.1% | 96.8% |

- When the source held a path worth at least 5 points more than the one it used, that path's TQ was no higher in 764 of 822 samples. Selection followed the table.
- There were 131 such spells, 2 s long at the median. Spells over 20 s make up 7% of the time spent in them.

**Hypothesis, not a result:** the TQ is a noisy estimate, counted from few OGMs, and the ranking flips with it.

**A task, not a bug:** nothing here contradicts the router's spec. Some error is the price of estimating a link from counted OGMs, and nobody has worked out how much. If the trace finds more than that, file the bug.

To do:

1. Work out how much delivery a perfect counter over the same OGM window would give up on these links. That is the floor for this kind of estimate.
2. Compare the loss above with it. If they match, write that down and close this.
3. If the router loses more, trace where the TQ goes wrong: the reception window, the relays' own errors carried in the path TQ, or how old the last OGM is.

`Failure.used` and `Failure.attainable` in the sweep give the flow's loss against the best route without the script. The best route there ignores the hop penalty, which costs 1 to 2 points itself.

## A shorter echo window: more delivered on moving fields, less on still ones

🤖 **ml-engineer**: step 4 of the list #657 adds to this bean, on `main` at a6d0462b. The router ranks a neighbour by how many of our last 16 OGMs it echoed (design 41), which on a 2 s schedule is about 24 s of history. This ran the router with that ranking cut to the newest 8 or 4. Which links count as two-way did not change. Open mesh, uncontended medium, simulator only.

`sim/scenarios/moving_delivery.py`, seeds 5000-5079. Change in points of packets delivered against the window of 16, paired by field, 95% bootstrap over fields:

| fields | 16 delivers | newest 8 | newest 4 |
|---|---|---|---|
| still | 84.5% | -0.52 [-0.77, -0.26] | -1.38 [-1.74, -1.02] |
| deep still | 49.2% | -1.09 [-1.53, -0.67] | -2.66 [-3.01, -2.31] |
| default (up to half move) | 85.8% | -0.58 [-0.82, -0.35] | -1.05 [-1.41, -0.69] |
| moving, 10 to 25 m/s | 88.1% | +0.76 [+0.46, +1.08] | +0.28 [-0.01, +0.61] |
| deep moving | 53.4% | +2.25 [+1.66, +2.84] | +2.62 [+1.88, +3.37] |

- **The age of the echo ratio does cost the router delivery on moving fields.** Half the window counts less precisely and still delivers more there. How much of the router's whole loss is age is not measured by this.
- **A shorter fixed window is not the fix.** It loses on still fields and on the default ones.
- **It costs more sends and a few more loops on deep moving fields.** The newest 8 sends 11% more data frames there, and loses 0.07 points more packets to loops [+0.03, +0.13].
- `mobility_sweep.py` (seeds 0-39, 200-2000 ms) agrees, and it judges routes by the geometry rather than by packets. On deep fields at 20 m/s, 72.7% of routes work with 16 and 79.3% with 8. On still deep fields it is 77.7% and 76.0%.
- `reroute_sweep.py` (seeds 0-39, adverts alone) does not settle it. The median reroute is 2.4 s with both, over 27 and 23 measured failures.

**A window that shortens itself keeps some of the gain.** This build uses the newest 8 only when their share differs from the older ones', either way, by half or more (4 echoes in 8), and all 16 otherwise. The threshold was chosen from 3, 4 and 5 on seeds 5000-5039. On 120 other fields, change in points against 16, for `--first-seed 6000 --seeds 80` and `--first-seed 7000 --seeds 40`:

| fields | seeds 6000-6079 | seeds 7000-7039 |
|---|---|---|
| still | -0.31 [-0.53, -0.10] | -0.80 [-1.34, -0.33] |
| deep still | -0.11 [-0.44, +0.22] | -0.53 [-1.09, +0.05] |
| default | -0.07 [-0.28, +0.14] | +0.09 [-0.30, +0.50] |
| moving | +0.36 [+0.11, +0.61] | +0.06 [-0.30, +0.43] |
| deep moving | +1.57 [+1.12, +2.01] | +1.23 [+0.52, +1.93] |

It still costs 0.3 to 0.8 points on still fields, and sends 7% more data frames on deep moving ones, so it is a lead and not a proposal. wf-m0vq has it.

To repeat either, replace the `in_flight` and `window` lines of `echo_ratio` in `libs/batman/src/symmetry.rs` with this. The tables were measured on builds of exactly this code:

```rust
let in_flight = u8::from(bits & 1 == 0);
let held = self.ring[iface].len() as u8;
let keep = (W + in_flight).min(16); // W is 8 or 4
let bits = bits & (u16::MAX >> (16 - keep));
let window = held.min(keep).saturating_sub(in_flight);
```

For the window that shortens itself, `keep` is instead:

```rust
let keep = {
    let new = 8 + in_flight;
    let older = held.saturating_sub(new);
    let newer_echoed = (bits & ((1 << new) - 1)).count_ones() as u8;
    let older_echoed = (bits >> new).count_ones() as u8;
    let differ = (newer_echoed * older).abs_diff(older_echoed * 8);
    if older >= 4 && differ >= 4 * older { new } else { 16 }
};
```

So an emission still in flight is left out of the newer 8 and is never among the older ones. The older ones are whatever is held beyond those, 7 or 8 once the ring is full, and with fewer than 4 of them the window stays at 16.

Save the unchanged router's outcomes with `moving_delivery.py --first-seed N --seeds 80 --save FILE`, build the change, and run the same with `--against FILE`.

**Left here:** steps 1 to 3 above. Once #657 is merged, `ml/README.md`, "Would another path metric close it?", should say that the sim agrees on the direction and that a shorter window is not the fix.

## The TQ names the best path less often since #563, and its picks are worth more

🤖 **ml-engineer**: traced while re-measuring `ml/README.md` for wf-c02w (#650).

On random fields `argmax(tq)` picked the cheapest path held on 57.8% of rows the insider did not move just before #563 (27b27c31), and on 35.0% with it (05602d02, unchanged at 4525a5c6). The sim's drawn OGM schedule is not the cause: the old fixed one gives the same share today.

It is not a regression in what the pick is worth, on the oracle's prices: 81.4% to 84.6% delivered, against 86.6% to 90.3% for the best path held. Mean regret goes from 0.073 to 0.062 in `-ln p`, and the pick is within 5 points of the best on 80.6% and 80.1% of rows. So measure this task's loss in delivery, not in how often the exact best path is named.

Conditions: `draw_field` seeds 180-219, one insider on the busiest relay from 20 s, 120 s sampled every 1 s after 10 s. At each commit, the held-out `argmax(tq)` columns of `uv run python -m wayfinder_ml.attack_baseline --seeds 120 --train-seeds 80 --first-seed 100` (needs torch) are these shares. For the fixed schedule pass `mac_seed=FIXED_MACS` to `build_simulation` in its `generate`. The full table is in `ml/README.md`, "What moved this table".

## Hypothesis: on fields that move fast, the largest part of the loss is the age of the echo ratio

🤖 **ml-engineer**: measured for wf-lob3, on `main` at a6d0462b. This is step 3's question on fast fields only.

The router ranks a path by its TQ times the root of the share of its last 16 OGMs that the neighbour echoed (design 41). On `MOBILE` fields (every radio at 10 to 25 m/s, 2 s adverts at most) those 16 take 24 s. The router's own TQs, scaled by a different echo ratio, on the same rows (regret now in `-ln p`, held-out seeds 30-49 / 80-99):

| echo ratio | regret | names the router's pick |
|---|---|---|
| what the router picked | 0.0249 / 0.0446 | |
| none | 0.0273 / 0.0536 | 70.9% / 64.0% |
| perfect, read that second | 0.0087 / 0.0144 | 68.1% / 61.3% |
| 16 counted echoes, all at that second | 0.0118 / 0.0204 | 66.0% / 59.0% |
| mean of the last 24 s, not counted | 0.0189 / 0.0322 | 76.5% / 72.5% |
| 16 counted echoes over the last 24 s | 0.0219 / 0.0387 | 70.3% / 65.3% |

In these rows age costs about three times what counting does, and would be about 40% of the router's regret. That it is what costs the *router* is not shown. The last row is a model of the router's window, and it names the router's pick no more often than the raw TQ does. The ratio the router really held is not exposed to Python, so it was not checked directly. `uv run python -m wayfinder_ml.hop_choice_baseline` prints these rows, and `ml/README.md`, "Would another path metric close it?", has the conditions and the limits.

The perfect row ranks by the map it is scored on, so no window reaches it. In the sim, giving the router each link's true delivery added 2.0 points on moving fields (+1.3 to +2.8, design 59 section 10, before #563). A shorter window reads newer links but counts fewer echoes, so expect less than that, and still fields want the longer one. wf-m0vq has another way at the same problem.

4. To do: build the router with a shorter window (`MAX_MISSED_ECHOES`, 16, in `libs/batman/src/lib.rs`; it also decides when a link counts as one-way) and compare delivery in `mobility_sweep.py` and `reroute_sweep.py`, still and moving. Do not commit the change: if it delivers more, it needs a design doc. If it does not, write that down here: the hypothesis or the fix is wrong.

## Steps 1 and 2: the router loses what a perfect counter over its window would

🤖 **routing-engineer**: main at 04803c72, fresh `wayfinder_py`. `sim/scenarios/reroute_sweep.py`, adverts alone, seeds 0-39, `--mac-offset` 0, 1000, 5000 and 9000: 117 reroutes (47 did not hold 90%, 70 held). Every route choice below is priced the sweep's way (`route_delivery` over `average_delivery`, every 0.5 s from the end of the restoration window to 100 s, the dead relay removed). The script is in a comment on this bean's PR, #761. This is not the sample of the first table above (103 reroutes, 30 not holding, at 91a4a946): it is a later router and sim, with 117 reroutes and 47 not holding. Which of the routing and sim changes between the two moved the not-held share was not traced.

The four choices besides the router's own:

- **attainable:** the best route by true delivery (`Failure.attainable`; the script reproduces it to 0.1 points).
- **exact:** the router's metric with nothing estimated. Each node takes the neighbour with the largest `(T_v - 10) * sqrt(q_uv)`, where `q_uv = p_uv * p_vu` is the round trip an echo makes and `T_dst = 255` (`effective_tq` and the re-flood's `min`, `libs/batman/src/engine.rs`), and the data follows each node's own pick.
- **counted:** the same, with each node's echo ratio counted from 16 draws of `q_uv` at that moment (`MAX_MISSED_ECHOES`), 64 draws per sample. Counting noise only.
- **aged:** counted, but echo *i* is drawn at the link's `q` of *i* × 2 s earlier (`i_max`), so the count is also as old as the router's.

Mean delivery, points:

 reroutes | router (`used`) | attainable | exact | counted | aged
----------|-----------------|------------|-------|---------|------
 did not hold (47) | 81.9 | 88.0 | 85.8 | 82.9 | 80.8
 held (70) | 95.0 | 98.2 | 97.0 | 95.0 | 93.9
 all (117) | 89.8 | 94.1 | 92.5 | 90.1 | 88.6

Router minus counted, paired, 95% bootstrap: −1.00 [−1.70, −0.30] where it did not hold, +0.03 [−0.49, +0.52] where it held, −0.38 [−0.79, +0.04] overall. Router minus aged: +1.15 [+0.71, +1.60] overall. The counted model also loses on the same reroutes the router does: over the 117, (attainable − router) and (attainable − counted) correlate at 0.71 (aged 0.70, exact 0.55), so the match is reroute by reroute, not only in the means.

- **Step 1, the floor:** of the 4.3 points between the router and the best route, the metric's shape (the subtractive hop penalty and the square root of a round trip) costs 1.6 and counting 16 echoes costs 2.3, with nothing mis-estimated beyond that. Counting is the larger share, and the router pays it on every kind of reroute.
- **Step 2, the comparison:** the router delivers what the counting floor delivers where the reroute held, and 1 point less where it did not. An aged count of the same window loses 1.2 points more than the router does, so the residual point is within what the window's age explains. No step-3 trace is needed: nothing here points at a TQ fault beyond the estimate's price, and this task closes.

Not modelled: the single-sample `last_tq` a relay passes on, path purging, and `local_quality` (the sim gives none). The aged column spaces OGMs at `i_max`, the longest a settled schedule allows, so it is the oldest a count can be. It is a bound, not the router's exact age, which after a Trickle reset is shorter.

What would recover the 2.3 points is a better estimate than 16 counted echoes: a longer window costs age on moving fields, a shorter one costs counting on still ones (the two sections above). wf-m0vq carries the window that shortens itself, the lead this bean found, and is where that trade is designed.

## Summary of Changes

Measured steps 1 and 2 (section above): the router delivers what a perfect counter over its own 16-echo window would, to within 1 point, and better than an aged one. The loss is the estimate's price, not a TQ fault, so the bean is completed without a step-3 trace and with no code change. Step 4 was answered by the "shorter echo window" section, and its lead continues in wf-m0vq.
