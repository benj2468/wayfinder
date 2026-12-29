---
# wf-hylh
title: 'feat(lora): hop frequencies in software on the wl55'
status: draft
type: feature
priority: low
tags:
    - area::routing
    - area::embedded
    - needs-design
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-28T03:35:56Z
---

Decided: a software MAC, not a new radio. Not started beyond the simulator's channel model (`sim/src/wayfinder_sim/hopping.py`). Moving a whole jammed mesh to a clear channel is a different thing: design 53, wf-j4mx.

- The WL55's radio (SX126x-based) has no LoRa FHSS, and LR-FHSS is transmit-only. So: slow per-packet or slotted hopping, by retuning.
- FCC 15.247 (902–928 MHz). Channels under 250 kHz: at least 50 hops, at most 0.4 s per 20 s, up to 1 W. Channels of 250–500 kHz: at least 25 hops, at most 0.4 s per 10 s, 0.25 W with fewer than 50 channels. 500 kHz LoRa may already qualify as digital modulation (1 W without hopping).
- It does not beat a full-band jammer.
- The hard part is the mesh: broadcast OGMs assume a shared channel, so hopping needs time sync, rendezvous and rejoin, and reworked flooding.

Order: a design doc, then the WL55 implementation, validated by a HIL run (Ben).

Was the "Frequency hopping" section of the agent roadmap.
