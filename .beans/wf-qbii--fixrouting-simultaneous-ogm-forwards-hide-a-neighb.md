---
# wf-qbii
title: 'fix(routing): simultaneous ogm forwards hide a neighbour''s echo on a lora segment'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-21T23:46:57Z
updated_at: 2026-12-23T01:00:00Z
---

🤖 **ml-engineer**: found moving `sim/scenarios/crowded_lora.py` to design 50's arrival timing (held back under §4; see that scenario's docstring).

**What happens.** On one shared LoRa segment (SF7/125 kHz, an advert is 72 ms on air), every neighbour of an advert's originator finishes receiving it at the same instant. Both LoRa drivers send at once (design 50 §3.2, delay 0), so they all forward it together. At the originator the forwards overlap, the nearest one wins the 6 dB capture, and the farther neighbour's forward, which is its echo, is lost on every round. Without the echo the originator never learns that the link to that neighbour works both ways, so it never routes through it.

**Smallest case.** `crowded_lora.build_simulation(2, 900.0, seed=3, timing="arrival")`: gw at 732 m and 912 m from s1 and s2, which are 354 m apart. The wiretap shows gw and the other sensor forwarding each sensor's advert at the same millisecond (e.g. 191.798 s) every round. The gateway learns both sensors; neither sensor ever learns the gateway; delivery 0.00 (tick timing: 1.00, where the forwards are spread by up to a tick).

**Numbers** (crowded_lora, adverts every 30 min, median delivery over seeds 0-9, tick → arrival at delay 0): 2 sensors 1.00 → 0.86, 4 sensors 1.00 → 0.29, 6 sensors 1.00 → 0.21, 8 sensors 0.99 → 0.56. At the 10 ms default delay: 1.00, 0.50, 0.31, 0.58, since 10 ms is far shorter than one advert's airtime. Per-seed deliveries are in quarters and sixths: whole sensors failing to route, not readings lost to collisions.

**Caveat: this is the simulator's result, not a measured one.** It rests on LoRa's transmit delay of 0 (design 50 §3.2), which is a reading of the driver source, not a measurement of a board; design 50 §4 holds the scenario back rather than publishing the collapse for exactly that reason. The 10 ms numbers above show how sensitive it is to that one value. **Before a forward jitter is designed, measure a RYLR998 node's receive-to-transmit latency on the HIL rig** (design 50, decision 4): if a real node's latency is already spread over an advert's airtime, the collapse does not happen on hardware.

**Likely answer** (design 50 §7), if the HIL measurement confirms it: a random delay on OGM forwards in the router, as batman-adv's kernel module jitters its forwards, sized to the medium's airtime rather than a fixed few ms. That is a routing-lane design doc. The pinned tests in `sim/tests/test_crowded_lora.py` (`test_arrival_timing_more_than_halves_delivery_so_the_scenario_is_held` for design 50 §4's criterion, `test_arrival_timing_loses_the_gateways_echo` for the mechanism) fail once the router fixes it, or once LoRa's delay in §3.2 is replaced by a measured one; either is the signal to re-measure and move the scenario.

**Also on simulated Wi-Fi, where it takes down a working route** (2026-12-22, found on `sim/scenarios/live_mesh.py` with `WIFI_6M`, design 56). The scout and the base sit on either side of a ridge and hear only the relay between them. Both re-flood the relay's OGM as soon as they get it. Carrier sense can't help, since neither hears the other, so the scout's copy buries the base's at the relay. After `MAX_MISSED_ECHOES` (16) in a row the relay stops selecting the base.

- Seed 1: the relay missed the base's copy of its OGMs 34 to 49, from 45.3 s to 66.9 s, and had no route to the base from 66.95 s to 68.35 s. Every one of the base's own OGMs arrived in that time, so this is not wf-q7ne.
- Seeds 0-29, from 56 to 69 s: 6 lost the route, for 0.3 to 3.4 s, and the worst delivered 0.73. With only those copies forced through, none lost it and all delivered 1.00.
- The 12-node grid in `libs/wayfinder-sandbox/tests/parity/grid.json`, 80 seeds, 160 corner-to-corner flows in the Python engine: 26 delivered under 0.9. With only the lost echoes forced through, 4 did, and mean delivery went from 0.947 to 0.981. The sandbox engine shows the same dips (24 of 160).
- On that grid the lost route often shows as a routing loop, not a gap: over seeds 0-9 in the Python engine, 140 of the 258 packets lost by the five flows under 0.9 circled until their TTL ran out (a sender repeats in the packet's hop list). Seed 5, n11 to n0: next hops to n0 ran n6, n7, n10, n5 and back to n6 from 19.60 s to 20.88 s, then n6, n7, n10 until 22.35 s, although n5 hears n0 directly. That cycle formed before any data was sent, at 19.6 s.

The same caveat applies: simulated nodes re-flood with no processing delay, and an advert is only about 0.1 ms on this radio, so a real host's scheduling jitter may spread them enough. Not measured.

## Summary of Changes

A node now waits a random time before it answers another node's OGM, by re-flood or by `OgmEcho`: up to 4 ms on a fast link, 40 ms on a medium one and 2 s on LoRa. The echoes mattered as much as the re-floods, since while a mesh forms every answer is an echo. Design 61 (`docs/design/implemented/61-random-wait-before-answering-an-ogm.md`) has the mechanism and the numbers.

- `CentralRouter::pace_refloods`, `poll_reflood` and `next_reflood_after` (`libs/wayfinder/src/lib.rs`) are called by the tokio driver (`libs/wayfinder-driver/src/driver.rs`, build closure and periodic arm), the board driver (`libs/wayfinder-embedded-driver/src/lib.rs`, `configure_interfaces` and both loops) and, for a caller that asks, the tick driver.
- Same runs as above: 0 of 30 lose the route, no grid flow delivers under 0.9, and with adverts every 30 minutes 2, 4, 6 and 8 LoRa sensors all have a median delivery of 1.00.
- The latency of a real board was not measured first, as asked above. Ben approved building the wait on 2026-12-22 while his boards are away. If real boards already answer at spread-out times, the wait helps less and costs only a slightly later answer. wf-r7lt tracks that measurement.
- Left for later: moving `crowded_lora.py` to arrival timing (wf-t1ck) and showing `refloods_unheld` to an operator (wf-unh3).
