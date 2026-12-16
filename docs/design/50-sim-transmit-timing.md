# 50 — When a simulated node puts a frame on the air

**Status:** Proposed. A change to the timing model of both simulation engines.
No code until Ben accepts it. §9 has three decisions for him.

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
round of the run. The 12-node grid of the kill-a-relay preset (450 m apart,
600 m range, so each node hears only its row and column neighbours), at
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
- Carrier sense with clear-channel assessment and exponential backoff
  (802.15.4's CSMA-CA). §3.2's random delay is the first model; CSMA-CA is a
  later one if a scenario needs it (§9).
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

A frame the router stages waits `U(0, tx_delay_max)` before it joins the
radio's queue, drawn per frame from the engine's delivery stream. Then the
existing medium takes over (one frame at a time, bounded queue, collisions
with capture, half-duplex). This is the one MAC parameter the sim models:

| Radio | `tx_delay_max` | Source |
|---|---|---|
| LoRa via RYLR998 (`libs/rylr998`) | 0 | `AT+SEND` transmits at once; the module exposes no listen-before-talk |
| LoRa via raw SX126x (`libs/lora-link`, WL55) | 0 | Our driver does no channel-activity detection before a send |
| BLE advertising (`libs/blue`) | 10 ms | Bluetooth Core spec: `advDelay`, a pseudo-random 0–10 ms added to every advertising event |
| 2.4 GHz scenarios with no named radio (the field grid, the presets) | 10 ms | Taken as BLE-like until a scenario names its radio (§9, decision 2) |

Schema: the scenario file's `radio` object gains `tx_delay_ms` (number,
`0..=100`). It is optional, and a file that omits it gets 0, which keeps
schema 1 valid. The presets set it explicitly. Python's `Medium` gains the
same field, `tx_delay_s`, and links with no `Medium` (no contention modelled)
apply it too, since it changes when a forward leaves even where nothing can
collide.

### 3.3 Measured in the sandbox engine

Prototyped in the sandbox engine (not committed): §3.1 plus §3.2, against
`main`. Same grid and preset as §1.

| Timing | Grid collisions/min, seeds 0–9 | Kill-a-relay delivery, seeds 0–4 | Its collisions / 180 s |
|---|---|---|---|
| `main` (tick grid) | 4 – 1656 | 0.94 – 0.98 | 0 – 467 |
| On arrival, `tx_delay_max` = 0 | 3498 – 4155 | 0.00 on every seed | ≈ 17,000 |
| On arrival, 0–2 ms | 3518 – 3853 | 0.82 – 0.96 | ≈ 10,000 |
| On arrival, 0–10 ms | 1378 – 1572 | 0.94 – 0.98 | 2943 – 3337 |

Two things follow. With 0–10 ms, the counts no longer depend on the seed
(spread ±7% where `main`'s was 400×) and delivery is where it was. And with no
delay at all the mesh collapses: every neighbour of a sender finishes
receiving at the same microsecond and forwards at once, so they collide at
every receiver they share. That is what a real radio with no
listen-before-talk does, which is why §3.2's 0 for LoRa is a claim to check
on the LoRa scenarios before anything is published from them (§7).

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
   except `red_team.py` switches to `"arrival"`. Every test pinned to one seed
   is re-pinned to a statement over a seed sweep (median, or a count of
   seeds), and the showcase data is regenerated. The PR states each showcase's
   headline before and after.
3. **The red-team battery moves (security lane).** `red_team.py` switches,
   and the security engineer re-verifies every verdict that changes. Then the
   switch and the tick timing's forward path are deleted.

## 5. Correctness argument

- **Seed independence**, tested directly. On the grid of §1, over seeds 0–7,
  the worst seed's collisions stay within 3× the median. This fails on
  `main` in both engines (sandbox: 4 to 942 in 30 s; Python: 0 to 400) and
  passes under arrival timing.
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
the jittered numbers. The showcases most exposed are `failover` and
`crowded_lora` (both published by `just sim-export`), and `selective_forwarding`,
`reroute_sweep` and `pulse_jam_sweep`.

## 7. What it may show about the router

Under arrival timing, the order in which a node hears the copies of one OGM is
set by hop count and airtime, as on real radios, not by a phase draw. If
selective forwarding or failover still swing between seeds once that is
true, the swing belongs to the router's selection among near-equal paths, and
it goes to the routing lane as a bean with the numbers (with wf-166 and
wf-227, which are about the same choice). If LoRa scenarios collapse at
`tx_delay_max` = 0 as §3.3's 10 Mb/s grid did, a random forward delay for OGMs
in the router (batman-adv's kernel module jitters its forwards) would be the
routing lane's answer, through a design doc. Neither is claimed here.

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

1. **Accept that measured results move**, published ones (`failover`,
   `crowded_lora`) included, and `selective_forwarding`'s finding first.
   Recommendation: yes. The current numbers rest on a phase draw.
2. **The transmit delay for scenarios that name no radio** (the field grid,
   the presets). Options: 10 ms (BLE-like), 0 (LoRa-like, which §3.3 shows
   collapses a dense 2.4 GHz grid), or require every scenario to name one.
   Recommendation: 10 ms by default, with each scenario's docstring naming the
   radio it stands for in PR 2.
3. **CSMA-CA for 802.15.4.** Recommendation: not now. No scenario models an
   802.15.4 radio by name today; add it with the first one that does.

## 10. Key file map

- `sim/src/wayfinder_sim/scenario.py`: `_tick_proc` (around line 1522),
  `_push_rx` (around line 1727), and `Simulation.__init__` for the
  `timing` switch.
- `sim/src/wayfinder_sim/medium.py`: `Medium` gains `tx_delay_s`.
- `sim/src/wayfinder_sim/sandbox.py`: maps `radio.tx_delay_ms` onto it.
- `libs/wayfinder-sandbox/src/engine.rs`: `rx_end`, `tick`, `enqueue`.
- `libs/wayfinder-sandbox/src/scenario.rs`: the `tx_delay_ms` field and its
  bound.
- `www/sim/sandbox/presets/*.json`: set `tx_delay_ms`.
- `sim/tests/test_sandbox.py`, `libs/wayfinder-sandbox/tests/engine.rs`: the
  seed-independence test.
