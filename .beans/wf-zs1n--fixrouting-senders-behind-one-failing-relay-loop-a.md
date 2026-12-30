---
# wf-zs1n
title: 'fix(routing): senders behind one failing relay loop a few packets when frames go out on arrival'
status: todo
type: bug
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-30T14:17:02Z
updated_at: 2026-12-30T14:17:02Z
---

🤖 **ml-engineer**: found while measuring design 71 on the built router (`wf-izh1`), with `sim/scenarios/shared_relay.py`.

**Layout.** Design 71 §4's shared relay: 3-6 senders that all hear each other and relay N, and only N hears D, over perfect wires. Signed, every radio tracks its data, 5 packets a second each to D. From 25 s N either drops every delivery report (`reports lost`) or loses 60% of the data by chance (`lossy relay`).

**What happens.** With `timing="arrival"`, on ebde41b9, seeds 0-5, packets sent 30-425 s:

| senders | arm | packets looped per run |
|---|---|---|
| 5 | reports lost | 0 to 4 (0-0.04%) |
| 5 | lossy relay | 2 to 15 (0.02-0.15%) |
| 6 | reports lost | 0 to 13 (0-0.11%) |
| 6 | lossy relay | 6 to 29 (0.05-0.25%) |

None loop with tracking off, and none with `timing="tick"`. A looped packet goes round the senders for 30-40 ms and is then handed to N, at the moment a new advert from D arrives. Seed 2, five senders, lossy relay, sent at 88.2 s: `S1 → S4 → S0 → S2 → S1 → S4 → S2 → N`. Design 71 §5 says the loop rule covers the move away from a failing hop; these are the senders moving between each other's offers while the newest number reaches them in turn.

**Why the router test misses it.** `nodes_that_share_a_failing_relay_do_not_loop` (`libs/wayfinder-test/src/integration_tests.rs`) runs on the synchronous harness, where a node handles each frame at its next step; the loops need frames sent as they arrive, with design 61's random wait.

**Pinned by** `sim/tests/test_shared_relay.py::test_senders_behind_a_lossy_relay_do_not_loop` (`known_bug`): five senders, lossy relay, arrival, seed 2, to 90 s.

The cost in radio sends is a separate, larger number and is in `shared_relay.py`'s docstring: 2.00 → 2.66 sends per packet for five senders with reports lost, against the prototype's 2.2.
