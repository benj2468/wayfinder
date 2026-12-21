# 50 — When a simulated node puts a frame on the air

**Status:** Accepted, with every recommendation in §9 (decision 4 as A),
when #370 merged, under the rule that merging a design PR accepts its
recommendations. PR 1 (§4) builds both engines. A change to the timing model
of both simulation engines.

**Scope:**
- `sim/src/wayfinder_sim/scenario.py` (`_tick_proc`, the reception path) and
  `medium.py`: the Python engine.
- `libs/wayfinder-sandbox` (`engine.rs`, `scenario.rs`): the browser engine
  (design 42), and the scenario schema's `radio` object.
- Re-pinning the tests and showcase data whose numbers move (§6), in the ML
  lane, and the red-team verdicts that move, in the security lane.
- **Not touched:** the router, `wayfinder-tick-driver`, any driver shell. The
  sim measures the router; this doc only changes the world around it.

## 1. Motivation

Both engines send a frame only when its node ticks. A node ticks every
`i_min / 4` (50 ms at the usual Trickle 200/2000 ms), on a grid of a phase it
draws at boot and keeps for the whole run. A received frame is handed to the
router at once (`push_rx`) but processed, and any forward put on the air, only
at the next tick. Two consequences, both measured on `main` (`311d22f`):

**Collisions are a lottery over the seed.** Two nodes that share a neighbour
and drew phases less than one airtime apart send over each other on every
round of the run. The 12-node grid of the kill-a-relay preset (450 m apart),
with its range cut to 600 m so each node hears only its row and column
neighbours (the preset's own 700 m also reaches the diagonal, 636 m), at
1 Mb/s, Trickle 200/2000 ms, no traffic but the routers' own, 60 s:

| Engine, seeds 0–9 | Collisions per minute |
|---|---|
| Sandbox (`sandbox-trace`) | 1656, 56, 8, 4, 19, 16, 66, 296, 42, 62 |
| Python (`sandbox.loads` of the same file) | 38, 84, 4, 981, 184, 828, 703, 6, 0, 52 |

Seed 0 in the sandbox put two such nodes 86 µs apart; seed 3 had no pair
closer than 1.4 ms. I recomputed every seed's phases from the engine's
splitmix64 draws. The two seeds with such a pair under 0.7 ms (0 and 7) are
the two with hundreds of collisions, and every other seed has under 70. On the kill-a-relay preset itself (10 Mb/s, 180 s),
8 of seeds 0–9 collide 0 times and seed 2 collides 467 times. The seed
measures one draw, not the medium. `pulse_jam_sweep.py` met the same lock
against a jammer's pulse train and worked around it with a 7 ms tick
(`TICK_MS`); that fixes one scenario, not the model.

**The forward delay is a hidden model parameter.** A real shell
(`wayfinder-driver`, `wayfinder-embedded-driver`) calls `handle_link_result`
as a frame arrives, so a forward leaves within processing time. In the sim it
leaves 0 to 1 tick later, by an amount fixed per node for the whole run.
Which relay's copy of an OGM arrives first is then decided by the phase draw,
and results that depend on that order move when the draw does. To measure
how much, I drew each wait between ticks uniformly from half a tick to one
and a half (a fix I tried and set aside, §8). That flips 10 of the sim's
1033 tests, all of which pass on `main`. Most of them (selective forwarding,
failover, mobility, reroute, and the two small policy and outsider tests) run
with no contended medium, so no collision is involved and only forward timing
changed:

| Test | `main` | Jittered ticks |
|---|---|---|
| `test_selective_forwarding` (seed 0, delivery past the attacker) | < 0.1 | 0.66 |
| `test_failover` (seed 0, delivery after the reroute) | ≥ 0.8 | 0.75 |
| `test_mobility_sweep` (deep fields, looped pair-samples) | ≤ 0.1% | 0.133% |
| `test_reroute_sweep` (two tests) | held reroutes ≥ 3; a loss cause > 0 | 2; 0 |
| `test_hopping` (spread hop set, delivery) | 1.0 | 0.974 |
| `test_adversary_policy`, `test_security` (a node answering an outsider) | as pinned | differ |
| `test_red_team`: outsider buys cert requests | HELD | GAP |
| `test_red_team`: CR 4/8 against the pulse | passes | fails |

Selective forwarding over seeds 0–5 shows it is not one unlucky seed:

| Seed | 0 | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| Delivery past the attacker, `main` | 0.02 | 0.00 | 0.06 | 0.05 | 0.40 | 0.00 |
| Same, jittered ticks | 0.66 | 0.45 | 0.03 | 0.24 | 0.54 | 0.03 |

That is the finding of the `selective_forwarding` showcase ("A relay that
keeps routing and drops the traffic"), which design 46 (#293) builds on. It is not
in `just sim-export`, so not on the site; `failover` is, and it flips too.
Under both timings the forward delay is an artefact: no real
node holds a frame for a fixed or random fraction of a 50 ms grid. So neither
column is the mesh's answer, and the sim cannot say which is closer until it
models when a real node transmits.

**What is lost if nothing is done:** every result that depends on
collisions or on which copy of an OGM arrives first rests on a seed's phase
draw, and the sandbox page (#368) will show a visitor 0 or 467 collisions for
the same scene depending on the seed box.

## 2. Goals / non-goals

Goals:
- A node processes a frame when it finishes receiving it, as every shell
  does, and its forwards go to the radio then.
- What happens between "the router staged a frame" and "it is on the air" is
  a per-radio model with cited parameters, not a side effect of the tick.
- Collision counts and route choices that do not depend on one boot-phase
  draw.
- Both engines change together (design 42 §5: a change to one is a change to
  the pair), and the parity test keeps passing.

Non-goals:
- CSMA-CA (carrier-sense multiple access with collision avoidance), 802.15.4's
  listen-before-talk rule: before sending, a radio waits a random backoff,
  checks the channel is clear (a CCA, clear-channel assessment), and on a busy
  channel backs off for longer and retries a few times before giving up.
  §3.2's random delay is the first model; CSMA-CA is a later one if a scenario
  needs it (§9).
- Any change to the router. If the new timing shows a routing problem (§7),
  the deliverable is numbers and a bean for the routing lane.
- Event-driven timers. Each node still ticks on a fixed cadence for its
  timers (Trickle, keep-alives, ageing), as decided before: "just tick each
  node, the node will handle if there is nothing to actually do". Only
  receptions add ticks.

## 3. Design

### 3.1 Process a reception when it ends

When a reception ends and the frame is delivered, the engine calls
`push_rx` and then ticks that node at once, so the router handles the frame
and stages its forwards at the instant the frame arrived. The periodic tick
chain is unchanged. In the sandbox this is `rx_end` calling `self.tick(n)`
after `push_rx`; in Python, `Simulation._push_rx` calls `_tick_node` after
the driver's `push_rx`.

A tick with nothing due is a no-op in the router, so the extra ticks cost one
`tick` call per delivered frame.

### 3.2 A transmit delay per radio

**Where it sits: at the head of the radio's queue.** A frame the router stages
joins the radio's queue at once, in the order the router staged it. When the
frame reaches the head of the queue (at once if the radio was idle, otherwise
when the frame ahead of it finishes), the radio waits `U(0, tx_delay_max)`,
drawn per transmission from the engine's delivery stream, and then sends it.
The radio counts as busy while it waits, so nothing overtakes the frame. This
is where both cited mechanisms sit on real hardware: `advDelay` is drawn per
advertising event and a CSMA backoff per attempt, both at the head of the
queue, and no radio here reorders its own queue. Two frames a node stages in
one tick (an OGM forward and a data forward) therefore leave in the order the
router staged them, as on a board. After the delay the existing medium takes
over unchanged (one frame at a time, bounded queue, collisions with capture,
half-duplex).

This is the one MAC parameter the sim models. The table says, per radio in
the repo, what the driver does between "staged" and "on the air", and what
the sim takes from it:

| Radio | What the driver does | `tx_delay_max` | Status |
|---|---|---|---|
| LoRa via RYLR998 (`libs/rylr998`) | `AT+SEND` transmits at once; the module exposes no listen-before-talk | 0 | Modelled |
| LoRa via raw SX126x (`libs/lora-link`, WL55) | Sends at once; our driver does no channel-activity detection | 0 | Modelled |
| BLE advertising (`libs/blue`) | Each fragment goes out on 4 advertising events at a 20 ms interval (`nrf_link.rs:51,57`, `std_link.rs:110`); every event carries the spec's `advDelay`, a pseudo-random 0–10 ms | 10 ms | **Not a model of `libs/blue`.** Only `advDelay` is taken. The repeats, the 20 ms interval and BLE's bitrate and fragment count are not modelled, and no scenario runs at them. 10 ms is a de-synchronising value borrowed from `advDelay` |
| 802.15.4, nRF52840 radio (`libs/nrf-ieee802154`) | One clear-channel assessment, `Cca::CarrierSense`; the frame is abandoned if the channel is busy (`lib.rs:270`, `:462-476`) | — | Not modelled. No scenario names this radio |
| 802.15.4, AT86RF233 (`libs/at86rf233`) | Sends at once, no CSMA-CA (`lib.rs:15`) | 0 if a scenario names it | Not modelled. No scenario names this radio |
| Anything else: a scenario that names no radio (the field grid, the presets, any hand-written file) | — | 10 ms | The default (§9, decision 2) |

**One default, in both engines.** A link or scenario that does not set the
delay gets 10 ms. 10 ms is chosen because it is the default that does not
collapse a mesh (§3.3: 0 gives 0.00 delivery on every seed of the preset), so
a hand-written file cannot fall into the collapse by omission. A scenario that
models LoRa sets 0 explicitly and says so in its docstring.

- **Sandbox:** the scenario file's `radio` object gains `tx_delay_ms`
  (number, `0..=100`), optional, default 10. Schema 1 stays valid; a schema-1
  file that omits it changes timing, which is the point of the doc. The
  presets set it explicitly.
- **Python:** the delay is a property of the `Link`, not of the `Medium`:
  `Link.tx_delay_s`, default `0.010`. Putting it on the link is what answers
  the no-`Medium` case: a link with `medium=None` has no queue and no
  airtime, but a forward still leaves `U(0, tx_delay_s)` after the router
  staged it, since that changes forward order even where nothing can collide.
  On such a link frames still leave in staging order (each waits for the one
  before it, as if a zero-airtime queue held them). `sandbox.py` maps
  `radio.tx_delay_ms` onto the one link it builds.

**An attacker's delay is the attacker's, not the radio's.** `advDelay` binds
a stock controller, not someone who wants to win a race. An attacker that
sends with no delay while honest relays wait up to 10 ms gets its copy out
first every time, and forward order decides results (§1, §7). So the radio's
`tx_delay_max` never applies to an adversary's transmissions:

- `Adversary` transmissions (`inject`, `flood`, an `on_hear` policy) go out
  when the attacker sends them, after its own `latency_ms`, as today. They do
  not draw a radio delay.
- `Insider` gains `tx_delay_ms: float = 0.0`, the delay the captured node
  draws from instead of its link's `tx_delay_s`. The default 0 is the worst
  case: a captured node that forwards with no delay. A scenario that wants a
  polite insider sets it.

PR 1 builds both, since the attack physics are the ML lane's. The red-team
battery then runs against the worst case by default, and PR 3 can add a
"rushing" variant where honest and attacker delays are compared.

### 3.3 Measured in the sandbox engine

Prototyped in the sandbox engine (not committed): §3.1 plus §3.2, with the
delay at the head of the queue, against `main`. Same grid and preset as §1.
The prototype's `tick` timing reproduces §1's row exactly (1656, 56, 8, 4, …),
so the grid is the same one.

| Timing | Grid collisions/min, seeds 0–9 | Kill-a-relay delivery, seeds 0–4 | Its collisions / 180 s |
|---|---|---|---|
| `main` (tick grid) | 4 – 1656 | 0.94 – 0.98 | 0 – 467 |
| On arrival, `tx_delay_max` = 0 | 3499 – 4292 | 0.00 on every seed | 16,967 – 17,531 |
| On arrival, 0–2 ms | 3402 – 3609 | 0.89 – 0.94 | 6440 – 6796 |
| On arrival, 0–10 ms | 1085 – 1252 | 0.93 – 0.98 | 1508 – 1694 |

For comparison I also ran the other placement, a per-frame delay before the
frame joins the queue (which can reorder two frames one node staged
together). At 0–10 ms it gives 1188–1315 grid collisions a minute,
0.91–0.98 delivery and 1784–1917 preset collisions. At 0 ms it collapses
the same way (0.00 delivery, about 17,000 collisions); at 2 ms it has about
10% more collisions (3407–3726 grid, 7201–7690 preset) and the same delivery
(0.90–0.97). So the conclusions below do
not depend on the placement, and the doc proposes head-of-queue for the
reason in §3.2, not for its numbers.

Two things follow. With 0–10 ms, the counts no longer depend on the seed
(spread ±7% where `main`'s was 400×) and delivery is where it was. And with no
delay at all the mesh collapses: every neighbour of a sender finishes
receiving at the same microsecond and forwards at once, so they collide at
every receiver they share. That is what a real radio with no
listen-before-talk does, which is why §3.2's 0 for LoRa is a claim to check
on the LoRa scenarios before anything is published from them (§4, PR 2).

## 4. Phasing

Three PRs, so each lane re-pins only its own numbers:

1. **Both engines, behind a switch (ML lane).** §3.1 and §3.2 in
   `scenario.py` and the sandbox engine. Python's `Simulation` takes
   `timing="tick"` (today's, the default) or `"arrival"`. The sandbox moves to
   arrival timing outright: it has published nothing, and the presets gain
   `tx_delay_ms`. The parity test runs Python with `"arrival"`. Tests: the
   seed-independence test from §5, plus the existing suite unchanged, since
   the default is the old timing.
2. **ML-lane scenarios move (ML lane).** Each scenario in `sim/scenarios/`
   except `red_team.py` switches to `"arrival"`, at its radio's delay from
   §3.2's table. Every test pinned to one seed is re-pinned to a statement
   over a seed sweep (median, or a count of seeds), and the showcase data is
   regenerated. The PR states each showcase's headline before and after.

   **A scenario that collapses at its radio's cited delay is held back, not
   published.** "Collapses" means its delivery under arrival timing falls
   below half of its delivery under tick timing, as the median over the seeds
   it sweeps. This is the case for a LoRa scenario at 0 (§3.3). Such a
   scenario stays on `timing="tick"`, its showcase data is not regenerated,
   and PR 2 lists it with both numbers. The collapse goes to the routing lane
   as a bean with those numbers, since its likely answer is a forward jitter
   in the router (§7). It is not published as the finding, because the 0 it
   rests on is itself an unverified claim about our drivers (§3.2's table
   says what each driver does, not what a deployed node's serial and MCU
   latency add). Ben can choose otherwise (§9, decision 4).
3. **The red-team battery moves (security lane).** `red_team.py` switches,
   and the security engineer re-verifies every verdict that changes, under
   §3.2's attacker delay (0 by default). **A verdict over a seed sweep holds
   on every seed or on none:** HELD means the attack failed on every seed
   swept, and GAP that it succeeded on at least one. The median rule of PR 2
   is for measurements, not verdicts. Then the switch and the tick timing's
   forward path are deleted, once no scenario held back by PR 2 still needs
   it (decision 4).

## 5. Correctness argument

- **Seed independence**, tested directly. On the grid of §1, over seeds 0–7,
  the worst seed's collisions stay within 3× the median. This fails on
  `main` in both engines (sandbox: 4 to 942 in 30 s; Python: 0 to 400) and
  passes under arrival timing.

  *As built (PR 1):* the bound is 3× the **best** seed, which is stricter
  than the median and still passes. On §1's grid in 30 s over seeds 0–7:

  | Engine | Tick (`ec0a2e0`) | Arrival, 0–10 ms |
  |---|---|---|
  | Sandbox | 4 – 942 | 611 – 732 |
  | Python | 4 – 577 | 644 – 850 |

  Both rules fail on tick timing and pass on arrival timing. Over 60 s and
  seeds 0–9 the sandbox gives 1085 – 1252, §3.3's row exactly, and Python
  1119 – 1334. §3.3's preset columns hold too: seeds 0–4 of the kill-a-relay
  preset at 10 ms deliver 0.93 – 0.98 with 1508 – 1694 collisions.

  The first version of this PR ran the grid at the preset's 700 m by mistake,
  which brings each node's diagonal neighbours into range. That grid
  collides about four times as often (4761 – 4999 a minute under arrival
  timing in the sandbox), and on it Python's tick counts (117 – 2750 in 30 s)
  have a median high enough that the median rule passed on `main`. Its
  numbers are not §1's grid and are not used here.
- **Determinism** stays: the delay is drawn from the engine's seeded stream,
  so a seed still reproduces a run exactly (the sandbox's existing
  `a_seed_reproduces_a_run_exactly` test).
- **Parity**: both engines draw the delay the same way, from the same
  distribution. The parity test's tolerances (design 42 §5) do not change.
- **Edge cases:** a node killed while a frame waits out its delay drops the
  frame, like a frame in its queue today (the epoch check). A reception that
  ends at the instant of a periodic tick produces two ticks; the second has
  nothing to do.

## 6. What moves

Every result that depends on collisions or on forward order moves, and that
is the point. The 10 tests in §1 are the ones known to flip under one other
timing; PR 2 and PR 3 re-measure each under arrival timing rather than assume
the jittered numbers.

One of them is a finding about `main`, not only about the new timing. The
red-team case "outsider buys cert requests" decides its verdict on a 1.25×
airtime threshold, and a change that only moved when forwards leave flipped
it from HELD to GAP. So today's HELD sits near that margin or on a phase
draw. The security lane is re-verifying it over a seed sweep under the
current timing, independently of PR 3 and of whether this doc is accepted.
The same applies, more weakly, to the "CR 4/8 against the pulse" check,
which guards design 48's LoRa numbers. The showcases most exposed are `failover` and
`crowded_lora` (both published by `just sim-export`), and `selective_forwarding`,
`reroute_sweep` and `pulse_jam_sweep`.

## 7. What it may show about the router

Under arrival timing, the order in which a node hears the copies of one OGM is
set by hop count and airtime, as on real radios, not by a phase draw. If
selective forwarding or failover still swing between seeds once that is
true, the swing belongs to the router's selection among near-equal paths, and
it goes to the routing lane as a bean with the numbers (with wf-166 and
wf-227, which are about the same choice). If LoRa scenarios collapse at
`tx_delay_max` = 0 as §3.3's 10 Mb/s grid did, PR 2 holds them back (§4) and
files the numbers; a random forward delay for OGMs in the router
(batman-adv's kernel module jitters its forwards) would be the routing lane's
answer, through a design doc. Neither is claimed here.

## 8. Alternatives considered

- **Jitter the tick, keep forwarding on the tick.** Each wait between ticks
  drawn from half a tick to one and a half. It removes the collision lottery
  (sandbox 305–432 per minute, Python 293–416) and keeps the presets'
  stories. But it keeps a forward delay of up to 75 ms that no real node has,
  and swaps one arbitrary forward order for another: it is the "jittered
  ticks" column of §1, which moves published results without making them more
  true. Rejected.
- **A shorter tick.** Shrinks the forward delay without removing it, and
  costs a tick per node per few ms for the whole run. `pulse_jam_sweep.py`
  does this already for its own reason. Rejected as the general fix.
- **Event-driven timers** (`next_deadline_ms`). Ben declined this before, and
  it is not needed: receptions are the only events that need an instant
  tick.
- **Fix the sandbox alone.** It has published nothing, so it could move first
  without re-pinning anything. But the two engines would then model different
  clocks, which design 42 §5 exists to prevent. Rejected; PR 1 moves both.

## 9. Decisions for Ben

Ben accepted the recommendations on decisions 1, 2 and 3 on 2026-12-19 (PR
#370). Decision 4 was accepted as A when #370 merged.

1. **Accept that measured results move**, published ones (`failover`,
   `crowded_lora`) included, and `selective_forwarding`'s finding first.
   **Accepted: yes.** The current numbers rest on a phase draw.
2. **The transmit delay a scenario gets when it names none** (the field
   grid, the presets, a hand-written sandbox file), in both engines and on
   links with or without a `Medium`. Options: 10 ms, 0 (LoRa-like, which §3.3
   shows collapses a dense 2.4 GHz grid), or require every scenario to set
   one. **Accepted: 10 ms.** Know what it is: a de-synchronising value
   taken from BLE's `advDelay`, **not** a model of `libs/blue` (which repeats
   each fragment on 4 events at 20 ms, none of which is modelled) nor of
   either 802.15.4 driver (§3.2's table). It is chosen because it is the
   default that cannot collapse a mesh by omission. PR 2 names, in each
   scenario's docstring, the radio it stands for.
3. **CSMA-CA for 802.15.4** (listen-before-talk with random backoff and
   retries; §2's non-goals define it). **Accepted: not now.** The nRF52840
   driver does one CCA and abandons the frame on a busy channel, the AT86RF233
   driver does no CSMA-CA at all (§3.2's table), and no scenario names either
   radio. Add the nRF52840's single-CCA behaviour with the first scenario that
   does. Modelling full CSMA-CA would model a radio we do not ship.
4. **What to do with a scenario that collapses under the new timing** (§4,
   PR 2). **Accepted: A, hold.**

   *Where it comes from.* Under this design a node forwards a frame the
   moment it finishes receiving it, plus its radio's random transmit delay.
   On 2.4 GHz that delay is 0–10 ms and spreads the forwards out. For LoRa
   §3.2 sets it to 0, because neither LoRa driver waits before sending. With
   0, every neighbour that heard a frame forwards it at the same instant, and
   the copies collide at every receiver they share. §3.3 shows what that does
   on a dense 2.4 GHz grid: delivery falls from 0.94–0.98 to 0.00 on every
   seed. The LoRa scenarios have not been run this way yet, so whether they
   collapse too is unknown until PR 2.

   *The question.* If PR 2 moves a LoRa scenario (say the published
   `crowded_lora`) to the new timing and its median delivery falls below half
   of today's, what is published?

   - **A, hold (recommended).** The scenario stays on tick timing and its
     published data is not regenerated. PR 2 lists it with both numbers and
     files a bean for the routing lane; the page notes that this showcase is
     still on the old timing.
   - **B, publish.** It moves like the others, and the site shows the
     collapse as the result ("a crowded LoRa mesh delivers almost nothing").

   *Why A.* The collapse would rest on the 0 ms delay, and that 0 is a
   reading of the driver source, not a measurement of a board. A real node
   adds serial and MCU latency between receiving and sending (the RYLR998 is
   driven over a UART with AT commands), which may or may not be enough to
   spread the forwards. B would claim something about the real mesh that
   nobody has measured, and if the collapse is an artefact of the 0 it is a
   wrong negative result to retract later.

   *What A costs.* The tick timing's forward path and the `timing` switch
   stay in both engines until the routing lane answers (likely with a small
   random delay on OGM forwards, as batman-adv's kernel module has: a design
   doc of its own), and a held showcase keeps numbers that rest on a
   boot-phase draw meanwhile.

   *A cheaper third route*, if the hardware is free: measure a RYLR998 node's
   receive-to-transmit latency on the HIL rig and use it as LoRa's delay in
   place of 0. That is a HIL run, not part of this design; it would make the
   question moot for that radio.

## 10. Key file map

- `sim/src/wayfinder_sim/scenario.py`: `_tick_proc` (around line 1522),
  `_push_rx` (around line 1727), and `Simulation.__init__` for the
  `timing` switch.
- `sim/src/wayfinder_sim/link.py`: `Link` gains `tx_delay_s`.
- `sim/src/wayfinder_sim/insider.py`: `Insider` gains `tx_delay_ms`.
- `sim/src/wayfinder_sim/sandbox.py`: maps `radio.tx_delay_ms` onto the link.
- `libs/wayfinder-sandbox/src/engine.rs`: `rx_end`, `tick`, `enqueue`.
- `libs/wayfinder-sandbox/src/scenario.rs`: the `tx_delay_ms` field and its
  bound.
- `www/sim/sandbox/presets/*.json`: set `tx_delay_ms`.
- `sim/tests/test_sandbox.py`, `libs/wayfinder-sandbox/tests/engine.rs`: the
  seed-independence test.
