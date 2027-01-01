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

Build docs/design/79: the machine table in CentralRouter (MAX_MACHINES, 0 on boards), addressing a machine's unicast to its node, the rate-limited unknown-unicast flood, UnicastFrom behind the bridge setting, and design 79 §4's metrics.

Today a unicast to a machine bridged behind a node does not arrive, on a plain mesh: confirmed by a wayfinder-test run on hub_and_two_spokes (design 79 §1).

Done when: design 79 §6's wayfinder-test tests pass, including hub-and-two-spokes reaching a machine behind a spoke, and its NixOS test (a namespace behind a bridge on one wayfinder-tap node pings one behind another, across a third). The router half is called from wayfinder-tap's handle_local path (libs/wayfinder-driver/src/driver.rs) and from the tick driver; boards carry MAX_MACHINES 0.
