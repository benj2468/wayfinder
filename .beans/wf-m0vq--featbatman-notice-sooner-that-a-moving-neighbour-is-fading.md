---
# wf-m0vq
title: 'feat(batman): notice sooner that a moving neighbour is fading'
status: draft
type: feature
priority: normal
tags:
    - area::routing
    - effort::M
    - needs-design
created_at: 2026-12-23T09:00:00Z
updated_at: 2026-12-23T09:00:00Z
---

Design 41 ranks a path by the share of our last 16 OGMs its neighbour echoed. When nodes move, that describes where the neighbour was. In the simulator, on fields where every node moves, ranking by signal quality instead delivers 1.8 points more (+1.1 to +2.6, design 59 section 10), but only because the simulator's signal quality predicts delivery exactly. It does not carry over to a real radio.

The lead: use the *change* in a neighbour's signal since its echoes were counted, for example to weigh recent echoes more when the signal is falling. A change does not depend on how a radio scales its reading, only on its direction. Not tried. Measure it with radios that read 6 dB high and low (section 10), and on Wi-Fi with retries, not only the uncontended medium.
