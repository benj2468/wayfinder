---
# wf-lk59
title: 'feat(ml): learn each link''s delivery from what a node hears'
status: todo
type: feature
priority: normal
tags:
    - area::ml
    - effort::L
created_at: 2026-12-22T20:05:00Z
updated_at: 2026-12-22T20:05:00Z
---

Stage 1 of design 59 (§3.2): a small recurrent model that estimates the share of frames a neighbour receives, used in place of design 41's counted echo ratio. It is worth building in Rust only if it beats the counted ratio live (§4).

Needs design 41 in the router first (wf-227): its echo bits are the main input, and it is the baseline to beat.
