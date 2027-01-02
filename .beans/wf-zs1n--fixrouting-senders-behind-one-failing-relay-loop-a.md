---
# wf-zs1n
title: 'perf(routing): senders behind one failing relay loop a few packets through the case design 71 §5 leaves open'
status: todo
type: task
priority: low
tags:
    - agent::routing
created_at: 2026-12-30T14:17:02Z
updated_at: 2027-01-02T08:04:03Z
---

🤖 **ml-engineer**: found while measuring design 71 on the built router (`wf-izh1`), with `sim/scenarios/shared_relay.py`.

**Layout.** Design 71 §4's shared relay: 3-6 senders that all hear each other and relay N, and only N hears D, over perfect wires. Signed, every radio tracks its data, 5 packets a second each to D. From 25 s N either drops every delivery report (`reports lost`) or loses 60% of the data by chance (`lossy relay`).

**What happens.** With `timing="arrival"`, on ebde41b9, seeds 0-5, packets sent 30-425 s. A packet counts as looped when some radio sent it twice (`Flow.hops`), whether or not it then arrived:

| senders | arm | packets looped per run |
|---|---|---|
| 3 | reports lost | 0 |
| 3 | lossy relay | 0 to 3 (0-0.05%) |
| 4 | reports lost | 0 to 7 (0-0.09%) |
| 4 | lossy relay | 0 to 8 (0-0.10%) |
| 5 | reports lost | 0 to 24 (0-0.24%) |
| 5 | lossy relay | 4 to 25 (0.04-0.25%) |
| 6 | reports lost | 1 to 34 (0.01-0.29%) |
| 6 | lossy relay | 10 to 36 (0.08-0.30%) |

None loop with tracking off, and none with `timing="tick"`. A loop goes round the senders for 30-40 ms after a new advert from D arrives, and is then handed to N.

**It is the case design 71 §5 leaves open**, not a move the loop rule forbids. Seed 2, five senders, lossy relay; every sender's alarm on N is up throughout. Just before 88.1 s, on D's number 65, S0 → S2, S1 → S4, S3 → S4, and S2 and S4 use N. Number 66 then arrives:

- 88.103 and 88.107: S0 and S1 hear 66 from N, and *keep* S2 and S4, which still offer 65 and are not failing. This is §5's first open case (design 47 §11): a node keeps a hop that is not failing on an older number while a failing hop brings the newest.
- 88.116: S4 leaves N for S0's offer of 66. 88.118: S2 leaves N for S1's offer of 66. Both are moves to the newest number, which the loop rule allows.
- That closes S2 → S1 → S4 → S0 → S2. By 88.159 every hop in it offers 66, so it holds at the newest number until the looped paths' TQ drops to 0 at 88.227-88.236 and the senders go back to N.

The packet sent at 88.2 by S1 shows it: `S1 → S4 → S0 → S2 → S1 → S4 → S2 → N`. Five packets sent then looped, and one of them arrived.

So this is an accepted limit measured at a rate, not a bug against the spec: §5 says it may happen, and up to 0.30% of packets is what it costs here. Design 71 §5's comparison is the fields, where 0.02 to 0.10% of packets loop with the rule and without it, and if that was counted with `Flow.fate`, as §4's shared-relay figures were, it is a floor: `fate` calls a looped packet that arrived delivered (`wf-izh1`).

**What to decide.** Whether to close the case at all. That is a change to design 47 §11 and 71 §5, in the routing-engineer's lane, against a cost of 0.30% of packets at worst, in a layout where the rule already costs 9-44% more sends.

**Why the router test misses it.** `nodes_that_share_a_failing_relay_do_not_loop` (`libs/wayfinder-test/src/integration_tests.rs`) runs on the synchronous harness. The routing-engineer will first try to reproduce it there with a finer virtual-clock step (#664).

**Pinned by** `sim/tests/test_shared_relay.py::test_senders_behind_a_lossy_relay_do_not_loop` (`known_bug`): five senders, lossy relay, arrival, seed 2, to 90 s. The seed and window are tied to one OGM schedule, so a router change that moves the timing can make it pass without closing the case.

**Still open after #643.** Seed 2 stopped looping, as the line above warned it might, but the case did not close: five senders, lossy relay, to 150 s, loop 0.3% and 0.1% of packets on seeds 0 and 1, and six senders 0.06-0.58% on seeds 0-5 (0.17-0.42% on `main`). The pin moved to seed 0.


## Tried in wayfinder-test (2027-01-02, main at 04803c72)

🤖 **routing-engineer**: **it did not reproduce in 72 runs of the synchronous harness, with clock steps of 20, 5 and 1 ms.** The harness has the shape of `nodes_that_share_a_failing_relay_do_not_loop` (senders on one shared `air` switch, `n` on `air` and `cable`, `d` on `cable`, signed, every sender tracking, Trickle 1-2 s, 25 s warm-up), with each sender sending 5 packets a second to `d` from 30 s to 150 s. A packet counts as looped when one radio puts it on `air` twice. The 24 configurations ran three times each, and a run differs from one invocation to the next for two reasons, both `HashMap` iteration order, which is seeded per process. The scratch test seeds each `cable` port's loss pattern by its index in `Switch::port_ids` (`libs/wayfinder-test/src/switch.rs:262`, `self.ports.keys()`), so which of `n`'s and `d`'s ports gets which pattern changes. And `TestHarness::tick` steps `self.machines.values_mut()` and `self.switches.values_mut()` (`libs/wayfinder-test/src/driver.rs:180`, `:184`), so the order nodes take delivery and emit within a step changes too (filed as `wf-ssyp`). The 72 runs are therefore 72 draws of loss pattern and node order, not 3 repeats of 24 fixed configurations. None of them looped:

| senders | arm | clock step | send phase | looped | runs where senders relayed for each other |
|---|---|---|---|---|---|
| 5, 6 | reports lost (every `DeliveryReport` on `cable` spoiled) | 20, 5, 1 ms | 2 offsets | 0 of 2,999 to 3,600 | 0 of 36 |
| 5, 6 | lossy relay (60% of the `UnicastTracked` frames put on `cable` spoiled, xorshift) | 20, 5, 1 ms | 2 offsets | 0 of 2,999 to 3,600 | 8 of 36 |

**The moves happen in some runs.** Two counts show it. *Relayed* is the number of times a radio put a packet on `air` that another radio had already sent. *Hop-steps* is the number of (clock step, sender) pairs at which `resolve_route` toward `d` named another sender. In the 8 runs above, 225 to 346 packets were relayed from one sender to another, and hop-steps ranged from 1,762 (20 ms step) to 56,281 (1 ms step). In the other 64 runs both counts were 0. Which runs relay changes from one invocation to the next, with the loss pattern and node order above. So senders do pick each other and forward for each other here, but in none of the 72 runs did a cycle close.

**Why, probably:** `TestHarness::settle` (`libs/wayfinder-test/src/driver.rs:226`) delivers every frame, re-floods included, before the clock moves. D's new number therefore reaches every sender, from `n` and from each other, at the same virtual instant. No packet is then forwarded while one sender has moved to number 66 and the next still holds 65. The 30-40 ms window the sim traced needs frames that take time to arrive, and the sim shows no loops with `timing="tick"` either. This fits the runs, but they do not show it: nothing here observes a sender holding an older number than its next hop. A finer step only makes the polls finer. It does not spread the deliveries out.

**What to decide:** whether to close the case. Options:

- **(a) recommended: keep it a measured limit at low**, pinned by the sim test above. It costs at most 0.58% of packets, in a layout where the rule already costs 9-44% more sends. In the traced seed the loop ended about 110 ms after it closed (88.118 to 88.227-88.236 s), when the looped paths reached TQ 0.
- **(b) give the harness a delivery delay per port**, so that a Rust test can pin the case on the virtual clock. That means changing `Switch` and `settle` to queue frames against time. It only pays off if (c) is taken, because the sim already pins the case.
- **(c) close design 47 §11's open case**, so that a node leaves a hop that brings an older number when a failing hop brings the newest. This changes the routing semantics of design 47 and design 71 §5, so a design doc comes first, and it would need (b) for its test.

The scratch test is in this bean's PR description.
