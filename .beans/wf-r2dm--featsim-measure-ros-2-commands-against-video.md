---
# wf-r2dm
title: 'feat(sim): measure ros 2 commands against a video stream over the docker mesh'
status: todo
type: feature
priority: normal
tags:
    - area::routing
created_at: 2026-12-21T23:15:00Z
updated_at: 2026-12-21T23:15:00Z
---

The second half of the ROS 2 demo. The first half put a ROS 2 container beside every node of the docker mesh and made its links shapeable (`topology.py up --ros`, `topology.py shape`).

**Scenario.** A base station, a relay robot and a scout, with a second, poorer path that avoids the relay. The scout streams video-sized messages to the base while the base sends it small, frequent drive commands. Weaken the relay's link, then cut it.

**Report**, for Fast DDS and for Zenoh, from one command: command latency and delivery, video throughput, and how long commands are out when the relay is cut.

**Why.** It is the "before" measurement for traffic classes (wf-wa92), which would otherwise be designed without a number to improve.

**Limits to state with the results.** `tc` shapes each sender on its own, so this does not model radios contending for a channel, and it supports no claim about range or a particular radio's throughput.
