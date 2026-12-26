---
# wf-rsgz
title: 'perf(batman): drop a next hop''s proof as soon as its delivery check fails'
status: todo
type: feature
priority: low
tags:
    - area::routing
created_at: 2026-12-26T07:08:38Z
updated_at: 2026-12-26T07:08:38Z
---

Part of design 36 §9.2, which left this out of the first build and said to file it if the wait proved long.

A next hop that fails the delivery check keeps its last proof until it lapses, `MAX_MISSED_PROOFS` intervals after it was earned. Until then this node goes on sending it data that it knows does not arrive.

Measured with a wormhole that swallows data (four-hop chain, 6 seeds, the default 1 s to 32 s advert schedule): each capture lasts 87 to 104 s, then 15 to 45 s pass with no route before the honest one is taken. On the simulator's 2 s schedule a capture lasts up to 8 s.

Proposed: `BatmanEngine::note_disproven(now, neighbor)`, which removes the proof and selects again. The router calls it when `OgmAuth` refuses a neighbour for a judged failure. A sole path is still credited, so it is not affected.
