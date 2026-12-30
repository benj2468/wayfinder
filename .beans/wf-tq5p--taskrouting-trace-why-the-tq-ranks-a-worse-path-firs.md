---
# wf-tq5p
title: 'task(routing): trace why the tq ranks a worse path first for seconds at a time'
status: todo
type: task
priority: normal
tags:
    - area::routing
    - area::sim
created_at: 2026-12-29T01:00:00Z
updated_at: 2026-12-29T01:00:00Z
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
