---
# wf-41bd
title: 'feat(routing): reach machines bridged behind a node on a plain mesh (design 79)'
status: todo
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2027-01-01T22:46:04Z
updated_at: 2027-01-01T22:46:04Z
---

Build docs/design/79: the machine table in CentralRouter (a FnvIndexMap, MAX_MACHINES 1,024 on the host and 2 on boards, a 14th RouterOps capacity; mesh feeders only for a known originator), addressing a machine's unicast to its node, the rate-limited unknown-unicast flood, UnicastFrom behind the bridge setting, and design 79 §4's metrics.

Today a unicast to a machine bridged behind a node does not arrive, on a plain mesh: confirmed by a wayfinder-test run on hub_and_two_spokes (design 79 §1).

Done when: design 79 §6's wayfinder-test tests pass, including hub-and-two-spokes reaching a machine behind a spoke, and its NixOS test (a namespace behind a bridge on one wayfinder-tap node pings one behind another, across a third). The router half is called from wayfinder-tap's handle_local path (libs/wayfinder-driver/src/driver.rs) and from the tick driver; every board build (nrf52840, nrf52840-dongle, stm32f411, wl55jc, esp32, esp32s3, esp32c6) carries MAX_MACHINES 2 and relays UnicastFrom, checked by CI's build-embedded, build-xtensa and build-stack-budget. The PR quotes the wl55jc's flash and statics before and after, from CI's footprint artifact for the PR against main (build-stack-budget alone does not show what learn, the flood bucket, the UnicastFrom relay arm and the counters cost the tightest board), and quotes just bench-against main for the handle_local and broadcast-delivery benches with learn in them. The existing unit tests that send to an unknown mac(2) on an unconverged router are rewritten to converge first or target an originator (design 79 §6). UnicastFrom passes gate_tx, the link rx/tx data gates, plan_dispatch's auth tagging and TrafficClass as Unicast does, and its header has a libs/batman/fuzz target, run before the PR.
