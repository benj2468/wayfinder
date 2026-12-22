---
# wf-g2xw
title: 'feat(sim): put a frame on the air when the node would, in both engines (design 50)'
status: in-progress
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-16T07:20:17Z
updated_at: 2026-12-21T00:15:04Z
---

🤖 **ml-engineer**: implementation of docs/design/50-sim-transmit-timing.md once Ben accepts it. Its §4 has the three PRs: both engines behind a switch, the ML-lane scenarios moved and re-pinned over seed sweeps, then the red-team battery (security lane), judged on every seed under a worst-case attacker delay of 0.

Why: both engines send only on a node's tick, on a grid of a phase fixed at boot. Collisions on the preset grid at 1 Mb/s range from 4 to 1656 a minute by seed alone (sandbox; Python 0 to 981), and results that depend on which relay's forward arrives first (the selective-forwarding finding design 46 builds on, and the published failover showcase) move with the phase draw. Numbers in design 50 §1 and §3.3.
