---
# wf-l0ra
title: 'fix(routing): longer routes cost a crowded lora channel a little delivery'
status: scrapped
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-22T23:05:00Z
updated_at: 2026-12-25T22:45:00Z
---

With design 41 (wf-227), `sim/scenarios/crowded_lora.py`'s field with adverts every 300 s delivers 0.5, 0.9 and 1.0 points less at 4, 8 and 14 sensors (30 seeds each, tick timing; the last interval crosses zero; measured since wf-w1f1, before it 0.8, 2.0 and 1.0). With adverts every 60 s nothing changes. The mesh sends the same number of adverts and echoes either way, but 30%, 56% and 13% more data frames: readings take more hops. Whether the extra hops cost the delivery, by colliding on the one shared channel, is not checked.

An idea, not tried: a per-hop penalty that reflects airtime on a shared slow channel. Weigh it against the gain the same detours bring elsewhere (design 41 §11).

## Reasons for Scrapping

🤖 Proposed for Ben to decide. Merging the pull request accepts it.

**The bug.** Since design 41, readings on a crowded LoRa channel take more hops, and slightly fewer arrive.

**What it costs.** 0.5, 0.9 and 1.0 points of delivery with 4, 8 and 14 sensors and adverts every 300 s. The last is not clearly different from zero. With adverts every 60 s nothing changes. The simulator sends 13 to 56% more data frames.

**What was tried.** Nothing. The one idea, a hop penalty that follows airtime, changes how every path is ranked, so it needs a design document first. It would give back some of what design 41 gained elsewhere.

**Not measured.** Whether the extra hops cause the loss. It is likely, since they share one channel, but nobody checked. Nothing was run on real LoRa radios.

**Reopen if** a real or simulated LoRa network loses more than a point or two to longer routes, or if airtime becomes part of the ranking for another reason.

**Tests.** No `known_bug` test names this bean.
