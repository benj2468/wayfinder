# 63 — Which route a full table drops: rank by demand, not by quality

**Status:** Proposed. Merging accepts the recommendations in §7.

**Scope:** which row `libs/batman`'s originator (routing) table gives up when it
is full and a new originator arrives. PR #564 (`wf-4s5x`) already implements the
rule recommended here. **Not touched:** which next hop a route uses, when a
silent route sinks or is dropped (design 62), the wire, and every timer.

---

## 1. Motivation

A node remembers a fixed number of others. When the table is full, admitting one
more means forgetting one. `main` forgets the originator heard longest ago, even
if every packet goes there. PR #564 drops silent originators first, then the one
that has gone longest without traffic.

Ben asked (2026-12-24) for a more critical look at that metric. His candidates:
the best hop for the most neighbours, the most throughput, the most recently
used, and the fastest, probably combined into one score, dropping the lowest.

| build | slots |
|---|---|
| STM32F411, STM32WL55 | 16 |
| nRF52840, ESP32, S3, C6 | 32 |
| `default` profile (simulator, tests) | 128 |
| `wayfinder-tap` (`host` profile) | 4,096 |

So this is a question about boards. A Linux node does not fill its table until a
mesh passes 4,096 radios. The simulator's 128 is a stand-in no product ships.

## 2. What the score should mean

Dropping a row costs the packets that need it before it is learned again. A good
score estimates that loss: **how much is this destination wanted, and is it still
there?** That separates the candidates before any measurement:

| candidate | what it says about that loss | already stored? |
|---|---|---|
| recently used | wanted now | one byte (#564) |
| throughput | how much is lost per second without it | one more byte |
| neighbours that send through us to it | how many depend on it | one or two bytes |
| rows that use it as their next hop | nothing: forwarding *through* a neighbour does not read that neighbour's row, only its proof, echoes and keep-alives | computed from the table |
| fastest, best quality | how good the route is, not whether anyone wants it | yes (`max_tq`) |
| silent (design 62) | whether it is still there | yes |

## 3. What was measured

One simulator build with the rule chosen at run time, so every rule met the same
meshes, seeds and traffic. Square grids 450 m apart, 1 to 10 s adverts, open
mesh, a radio with no airtime limit. Most runs are 40 radios with 32 slots, the
ESP and nRF size, over 8 seeds. "Fastest" is route quality (TQ); link bit rate
was not tried. Every rule except `main` drops silent rows first.

The build is `d64a1512` on the branch `claude/project-thread-uu9dig`, not for
merging; `design-63/README.md` there names the rule numbers and the commands. HQ
and every other radio send each other 0.5 packets/s in the first two columns. The
mixed columns are 0.1/s each way plus six pairs at 4/s, and in the last each radio
sends to three others at 0.1, 0.5 or 2/s. Counting starts at 40 s and lasts 40 s.
Starting it at 100 s instead, for all eight rules on the first two columns and the
rules marked † on the rest, moved nothing by more than 1 point, except that the two
rules mixing in quality gained 3 to 4 on traffic to HQ. The order is the same.

**Share of packets delivered, %, 40 radios, 32 slots**

| rule: drop the row with the… | all to HQ | HQ to all | reports to HQ, mixed with heavy flows | the heavy flows | random pairs, 0.5/s |
|---|---|---|---|---|---|
| oldest advert (`main`) | 76.4 | 77.3 | 76.5 | 79.5 | 81.0 |
| **longest without traffic (#564)** † | **99.2** | **81.6** | **99.7** | **99.3** | **99.9** |
| least throughput | 99.2 | 82.4 | 99.7 | 99.3 | 99.9 |
| fewest neighbours sending through us | 99.2 | 81.3 | 99.6 | 99.3 | 99.9 |
| fewest rows using it as next hop | 73.9 | 75.8 | 73.8 | 77.2 | 78.8 |
| lowest quality | 57.1 | 79.1 | 60.1 | 78.9 | 85.6 |
| weighted sum of all five † | 88.1 | 76.0 | 78.8 | 96.3 | 95.3 |
| #564, ties broken by quality † | 87.9 | 76.2 | 79.2 | 96.2 | 95.3 |

The 32 slots cap "HQ to all" at 32/39 = 82%, so three rules are already at the
limit there.

1. **Every demand signal works, and they tie.** Used recently, used a lot and
   used by many neighbours pick nearly the same rows.
2. **Quality makes any score worse.** Even as a tie-breaker it cost 11 points of
   traffic to HQ (4 to 18 across the 8 seeds), or 9 counted from 100 s. The rows
   that tie are the ones never used, not the ones in use. A node far from HQ that
   has lost HQ's row learns it again as a never-used row of low quality, so the
   next newcomer pushes it out before a packet arrives to mark it. Broken by age,
   the tie leaves it there long enough to be used once, and then it stays.
   Counting HQ's row each time it was dropped, over 8 seeds and 40 s:

   | rule | dropped, never used since learned | dropped, had been used |
   |---|---|---|
   | `main` | 28 | 1,294 |
   | #564 | 29 | 0 |
   | #564, ties broken by quality | 199 | 0 |
   | lowest quality | 782 | 461 |

   So #564 holds HQ by its score. Its tie-break only decides who gets a first
   chance. Frames per second were level (7.8 against 8.2 per radio), so this is
   not the advert storm of §6.
3. **The combined score loses to its own best part**, because of quality, by 11
   to 21 points on traffic to HQ. Equal weights gave the same result.

At 144 radios and 128 slots (2 seeds) the order holds: to HQ, 85.0% on `main`,
99.4% with #564, 99.6% by throughput, 86.8% combined.

**A second build**, written without seeing the first, checks this. It is
`9aa6a52e` on `agent/routing/route-keep-score-prototype`, not for merging; the
docstring of `sim/scenarios/keep_rule.py` has the commands. Same grid, radio,
adverts and size, 8 seeds. Each flow is 0.5 packets/s, starts at 60 s, and is
counted from then for 60 s. With 128 slots, so that everything fits, it delivers
99.8% to HQ and 99.7% from it.

| rule | all to HQ | HQ to all | random pairs |
|---|---|---|---|
| `main` | 79.5 | 77.5 | 81.2 |
| **#564** | **98.5** | **82.4** | **99.2** |
| least throughput | 98.5 | 83.8 | 99.2 |
| fewest neighbours sending through us | 98.5 | 82.6 | 99.2 |
| fewest rows using it as next hop | 77.3 | 75.5 | 79.1 |
| lowest quality | 57.9 | 80.0 | 79.5 |
| equal sum of all five | 95.3 | 77.8 | 93.5 |
| #564, ties broken by quality | 95.3 | 77.8 | 93.5 |

- **Same order, smaller gap.** The quality tie-breaker cost 3 points to HQ, not 9
  to 11, and was ahead on 2 of 8 seeds. On random pairs it cost 6 and lost on
  every seed.
- **Same cause.** Under the tie-breaker HQ's row was dropped 20 times a run,
  always before its first use, and never under #564. If that is the whole cause,
  traffic from power-on, before tables fill, should remove the loss. It does:
  99.8% under both rules.

## 4. Where the demand signals differ

**Throughput favours busy routes when everything is in use.** With HQ sending to
each radio at 0.5, 2 or 8 packets/s, it delivered 98.8% of the 2/s flows against
96.0%, but left more flows with nothing (5.9 a run against 1.4).

**Throughput can be bought.** One member sending 4 packets/s to every address
fills the tables with busy rows. Others' traffic to HQ, in the first build (its
published commit does not include this workload, so these cannot be rerun):

| rule | nobody hogging (§3) | 0.5/s to each | 4/s to each |
|---|---|---|---|
| `main` | 76.4 | 76.8 | 76.6 |
| #564 | 99.2 | 97.3 | 94.0 |
| throughput | 99.2 | 94.0 | 87.6 (worst seed 28 points below #564) |
| neighbours sending through us | 99.2 | 97.5 | 95.2 |

In the second build it depends on where that member sits. At 4/s to each address,
mean of 8 seeds (worst seed):

| rule | next to HQ | mid-grid | far corner |
|---|---|---|---|
| #564 | 90.5 (79.6) | 98.5 (96.1) | 98.5 (95.9) |
| throughput | 92.5 (58.0) | 98.4 (95.6) | 98.5 (95.7) |
| neighbours sending through us | 98.6 (95.9) | 98.5 (95.9) | 98.5 (96.0) |
| #564, ties broken by neighbours | 97.4 (91.6) | 98.5 (96.1) | 98.5 (95.9) |

So #564 is not immune: a member next to HQ cost it 8 points. Throughput was no
worse on average, but has the worst seed.

**Counting neighbours resists that best** in both builds, by about a point in the
first and 8 next to HQ in the second. In the first build it also returned
faster after 4 of 40 radios left at once: 63/90/90% from HQ over three 15 s
windows, against 59/86/91% for #564 and 73/87/87% on `main`. The gain is within
the spread between seeds for the first window. As a tie-breaker under #564's
order it changed nothing there and gained a point against the hog, 7 next to HQ in
the second build. Only the hog was measured twice; the rest of this section, and
the numbers in §5, §6 and §8, come from the first build alone.

Other rules tried, none better: folding silence into the score instead of
dropping silent rows first; remembering which missing destinations were wanted
(it spreads the loss over more destinations, and cost 12 points from HQ in the
mixed traffic); throughput weighted by quality.

## 5. Must a new route beat the lowest score to get in?

No. It should always be admitted, for a reason particular to this engine: a node
re-floods an advert only if it holds a route to its originator, so refusing a row
would also hide that originator from every node behind this one.

It does not churn the rows that matter. A new row has carried nothing, so it is
the next to go, and newcomers take turns in the few idle slots. A new destination
that gets traffic keeps its place from its first packet.

One member inventing 40 radios, on a 30-radio mesh that otherwise fits, shows it
(6 seeds, to HQ): 54.0% on `main`, 97.5% with #564, and 95.4% if the attacker
also sends traffic to its inventions. An authenticated mesh rejects invented
radios outright.

## 6. What matters more than the score

**The number of slots.** With a demand rule, what is lost is what does not fit:

| radios | slots | to HQ | from HQ | most that could fit from HQ |
|---|---|---|---|---|
| 64 | 32 | 94.8 | 48.6 | 51 |
| 64 | 64 | 99.7 | 99.7 | 100 |
| 144 | 128 | 99.4 | 87.9 | 90 |
| 144 | 256 | 99.5 | 99.5 | 100 |

(The first row has the larger eviction memory described below; without it, 92.7
and 20.0.) Going from 32 to
64 slots adds 8.4 KB to the engine, measured on a 64-bit host.

**Advert traffic past the table.** Once more than 16 originators are outside the
table, adverts multiply (`wf-m16s`). The last column remembers 64 evicted
originators instead of 16. **That is not #568's fix**, which changes when a
neighbour counts as new and keeps hashes instead; its own figures are in its bean.

| radios | slots | frames/s per node, today | 64 remembered |
|---|---|---|---|
| 64 | 32 | 76 to 369 | 11 |
| 169 | 128 | 200 | 28 |

This happens with every rule, `main` included. With 32 slots, 49 radios sent 9
frames/s per node, 50 sent 20 and 52 sent 54, so the edge is slots + 16 others:
50 radios for an ESP or nRF board and, by the same sum, 34 for an STM32. The
simulated radio had no airtime limit; a real one would probably be swamped.

## 7. Decisions

1. **Keep #564's order as the score.** It is one number already: whether the
   originator is live, then how recently it carried traffic, and the lowest goes.
   It uses one byte and no combination tried beat it on ordinary traffic. A busy
   sender can buy a tie, which next to HQ costs others up to 20 points (§4).
2. **Do not put quality or speed in it.** Quality lowered delivery in both builds;
   link bit rate was not measured. They choose between *paths to one
   destination*, where they belong. That is also why the neighbour-link table
   (#559) should keep its own order: its rows are alternatives for reaching the
   same neighbour, so there the slower one is the right one to lose. The two
   tables share only the first step, silent rows first.
3. **Do not count throughput.** It gains nothing to HQ or on random pairs, costs
   another byte, and had the worst seed against a busy member in both builds.
4. **Leave "how many neighbours send through us" out of #564**, and follow up in
   `wf-l485`: as a tie-breaker it recovered 7 of the 8 points lost to a member next to
   HQ. The bean asks for a rerun and a one or two byte count before any code.
5. **Fix the advert storm** (`wf-m16s`) before any further tuning. How is being
   worked out in #568, and accepting this design does not accept that.

## 8. Limits

- #564's known cost stands. After many radios leave at once, delivery from HQ is
  14 points below `main` for the first 15 s, level by 30 s and 3 above after
  that. After three busy relays die it is ahead of `main` at 40 radios; at 144
  the first 15 s to HQ were worse (42% against 66%, 2 seeds) and the rest better.
- Grids only, nothing moving, no board. Two seeds at 144 and 169 radios.
- A second, weaker radio on every node changed nothing between #564 and the
  next-hop count (6 seeds).
