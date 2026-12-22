---
# wf-k7rq
title: 'fix(routing): a neighbour reached over both raw l2 and lora is sent to over lora, the slower link'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-21T22:20:00Z
updated_at: 2026-12-22T00:20:00Z
---

🤖 Filed at Ben's request. Found by reading the code on `main` at `5b4e250` while planning a node that carries a fast radio (Wi-Fi HaLow or similar, through `RawL2`) next to LoRa. Not reproduced on radios.

**What happens.** When one neighbour is heard on several interfaces, `LinkQualityTable::best_interface_for` (`libs/wayfinder/src/link_quality.rs`) picks the one with the highest `ewma_quality`. That is an `Option<u8>`, and `None` orders below every `Some`. `RawL2Link::recv` (`libs/wayfinder-driver/src/raw.rs`) returns `LinkMetrics::default()`, because `AF_PACKET` carries no signal information, so its row stays `None`. A LoRa row has a real RSSI and SNR, so LoRa wins however weak it is, and unicast to that neighbour leaves on a link of a few kbit/s while one of several Mbit/s is up. `UdpMulti` reports no metrics either.

**This ordering is deliberate and tested.** `best_interface_prefers_a_measured_link_over_an_unmeasured_one` pins it, and `normalize_quality`'s doc explains it. The reasoning holds between two radios of similar speed. It does not hold when the unmeasured link is much the faster one.

**When it applies.**

- Open mesh: `interface_toward` (`libs/wayfinder/src/lib.rs`) uses this order, among the interfaces the neighbour has shown it hears us on when there are any.
- Authenticated mesh: a current next-hop proof wins first (`proven_interface`), and it names the interface the neighbour last answered a challenge on. That choice does not look at speed either.
- Not affected: choosing between different next hops. An unmeasured link does not clamp TQ.

**The wider gap.** Reporting RSSI from the fast link would only narrow this. Signal strength is not comparable across radios, so a strong LoRa link could still beat a fair fast one. The choice needs some notion of link speed.

**What a fix should answer.**

1. Where a link's speed comes from: a per-link setting in `LinkConfig`, a value the `LinkT` declares, or a measurement.
2. How speed and quality combine, so that a fast link that is nearly dead still loses to a working slow one.
3. What the authenticated path does when a neighbour has proven itself on more than one interface. `proven` holds one interface per neighbour today.

**Done when** a two-interface test, with one metric-less link declared fast and one LoRa-like link with good RSSI, sends unicast over the fast link, and moves to LoRa when the fast link goes quiet, on both an open and an authenticated mesh.

Related: wf-wa92 (traffic classes, which could send low-rate control over LoRa on purpose), wf-14 (per-link runtime configuration), design 41 §2 (leaves egress interface choice out of scope).

## Summary of Changes

Design 52 (`docs/design/implemented/52-link-speed-egress.md`). Reproduced first in `libs/wayfinder-test`, on an open and an authenticated mesh.

1. Each `LinkT` declares a speed class (`slow`, `medium`, `fast`), and a host link's config can override it with `speed`.
2. A link the neighbour is still heard on wins, then the faster one, then the better signal. A link measured as nearly dead loses its speed advantage.
3. On an authenticated mesh the proof still decides. The first challenge of a round now goes only to the fastest links and the retry to every link, so the neighbour proves itself on the fast link when that works.

Follow-ups: wf-e7q2 (table eviction), wf-s4mb (showing the speed to an operator).
