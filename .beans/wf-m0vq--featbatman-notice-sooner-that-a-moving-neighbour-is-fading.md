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

Design 41 ranks a path by the share of our last 16 OGMs its neighbour echoed. When nodes move, that describes where the neighbour was. In the simulator, on fields where every node moves, a learned estimate that also sees each link's signal quality delivers 1.3 points more than the echo ratio (+0.6 to +2.1, design 59 section 10), and nowhere else. In this simulator signal quality almost determines delivery (`sim/src/wayfinder_sim/channel.py:200-209`), which a real radio's reading does not, so the gain is not expected to carry over as is.

The lead: use the *change* in a neighbour's signal since its echoes were counted, for example to weigh recent echoes more when the signal is falling. A change does not depend on how a radio scales its reading, only on its direction. Not tried. Measure it, and the learned estimate beside it, with radios whose reported signal reads 6 dB high and 6 dB low (shift only the reading the node sees, not the link's delivery, and do not retrain), and on Wi-Fi with retries, not only the uncontended medium.
