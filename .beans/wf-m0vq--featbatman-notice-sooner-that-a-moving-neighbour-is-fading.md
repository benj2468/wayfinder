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
updated_at: 2026-12-30T05:44:39Z
---

Design 41 ranks a path by the share of our last 16 OGMs its neighbour echoed. When nodes move, that describes where the neighbour was. In the simulator, on fields where every node moves, a learned estimate that also sees each link's signal quality delivers 1.3 points more than the echo ratio (+0.6 to +2.1, design 59 section 10), and nowhere else. In this simulator signal quality almost determines delivery (`sim/src/wayfinder_sim/channel.py:200-209`), which a real radio's reading does not, so the gain is not expected to carry over as is.

The lead: use the *change* in a neighbour's signal since its echoes were counted, for example to weigh recent echoes more when the signal is falling. A change does not depend on how a radio scales its reading, only on its direction. Not tried. Measure it, and the learned estimate beside it, with radios whose reported signal reads 6 dB high and 6 dB low (shift only the reading the node sees, not the link's delivery, and do not retrain), and on Wi-Fi with retries, not only the uncontended medium.

## A first try, without the signal (2026-12-30)

🤖 **ml-engineer**: the echoes alone can show a link changing. Ranking by the newest 8 of the 16 only when their share differs from the older ones' by half or more delivers +1.52 points [+1.07, +1.98] on deep fields where every radio moves, and +0.28 [+0.02, +0.56] on the shallower ones. It costs 0.55 points [0.27, 0.85] where nothing moves, because a lossy link's count sometimes changes that much by chance. wf-tq5p has the setup and the plain shorter windows.

It reads no signal, so a radio that reads 6 dB high or low cannot change it. Not tried: Wi-Fi with retries, or requiring the signal to have moved as well, which might remove the cost on still fields. `sim/scenarios/moving_delivery.py` compares two builds on both kinds of field.
