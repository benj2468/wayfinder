---
# wf-r7lt
title: 'chore(hil): measure how long a lora node takes to answer an ogm'
status: todo
type: task
priority: normal
tags:
    - area::routing
    - agent::hil
created_at: 2026-12-23T01:50:00Z
updated_at: 2026-12-23T01:50:00Z
---

Design 61 makes a node wait a random time before it answers another node's OGM, up to 2 s on LoRa, because in the simulator the neighbours of a node all answer at the same instant and collide. No board has been measured. Two questions for the rig, both on RYLR998 nodes (an advert is 72 ms on the air at SF7, 125 kHz):

1. **Do real answers coincide?** With the wait off (a driver that never calls `pace_refloods`), the spread of the time from the end of a received OGM to the start of the answer, over at least 100 rounds and two boards. If it is already well over 72 ms, the collisions wf-qbii describes do not happen on this radio.
2. **Is the 2 s window right?** With the wait on, how often two neighbours that cannot hear each other both reach the node between them, at 2 s and at a shorter window.

If the answers do not coincide, shorten or drop `LinkSpeed::reflood_window` for slow links: each hop of route news costs up to that window. Needs two boards that cannot hear each other and one that hears both, which design 43's rig may not have yet.
