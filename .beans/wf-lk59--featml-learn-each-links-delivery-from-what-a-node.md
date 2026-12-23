---
# wf-lk59
title: 'feat(ml): learn each link''s delivery from what a node hears'
status: scrapped
type: feature
priority: normal
tags:
    - area::ml
    - effort::L
created_at: 2026-12-22T20:05:00Z
updated_at: 2026-12-23T09:00:00Z
---

Stage 1 of design 59 (§3.2): a small recurrent model that estimates the share of frames a neighbour receives, used in place of design 41's counted echo ratio. It is worth building in Rust only if it beats the counted ratio live (§4).

Needs design 41 in the router first (wf-227): its echo bits are the main input, and it is the baseline to beat.

## Reasons for Scrapping

Measured inside the simulated router against design 41's echo ratio, and not built (design 59 section 10). On fresh fields it gains only where every node moves (+1.3 points, +0.6 to +2.1), and nowhere else. On contended Wi-Fi with retries it fails design 59's shipping test (loops 0.62% of packets, sends per packet +14%). Even each link's true delivery adds only 0.5 to 2.0 points over the echo ratio, a formula on signal quality alone does as well as the network (+1.8), and that formula is the simulator's own: with radios that report 6 dB too much, the network's gain falls from +1.6 to +0.3 (seeds 1000-1039). Stage 2 is dropped with it. The code is `link_in_router.py` on `agent/ml/steering-experiment`; wf-m0vq has the lead that came out of it.
