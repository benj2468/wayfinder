---
# wf-qbii
title: 'fix(routing): simultaneous ogm forwards hide a neighbour''s echo on a lora segment'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-21T23:46:57Z
updated_at: 2026-12-21T23:46:57Z
---

🤖 **ml-engineer**: found moving `sim/scenarios/crowded_lora.py` to design 50's arrival timing (held back under §4; see that scenario's docstring).

**What happens.** On one shared LoRa segment (SF7/125 kHz, an advert is 72 ms on air), every neighbour of an advert's originator finishes receiving it at the same instant. Both LoRa drivers send at once (design 50 §3.2, delay 0), so they all forward it together. At the originator the forwards overlap, the nearest one wins the 6 dB capture, and the farther neighbour's forward, which is its echo, is lost on every round. Without the echo the originator never learns that the link to that neighbour works both ways, so it never routes through it.

**Smallest case.** `crowded_lora.build_simulation(2, 900.0, seed=3, timing="arrival")`: gw at 732 m and 912 m from s1 and s2, which are 354 m apart. The wiretap shows gw and the other sensor forwarding each sensor's advert at the same millisecond (e.g. 191.798 s) every round. The gateway learns both sensors; neither sensor ever learns the gateway; delivery 0.00 (tick timing: 1.00, where the forwards are spread by up to a tick).

**Numbers** (crowded_lora, adverts every 30 min, median delivery over seeds 0-9, tick → arrival at delay 0): 2 sensors 1.00 → 0.86, 4 sensors 1.00 → 0.29, 6 sensors 1.00 → 0.21, 8 sensors 0.99 → 0.56. At the 10 ms default delay: 1.00, 0.50, 0.31, 0.58, since 10 ms is far shorter than one advert's airtime. Per-seed deliveries are in quarters and sixths: whole sensors failing to route, not readings lost to collisions.

**Likely answer** (design 50 §7): a random delay on OGM forwards in the router, as batman-adv's kernel module jitters its forwards, sized to the medium's airtime rather than a fixed few ms. That is a routing-lane design doc. The pinned test `test_arrival_timing_loses_the_gateways_echo_so_the_scenario_is_held` in `sim/tests/test_crowded_lora.py` fails once the router fixes it, which is the signal to move the scenario.
