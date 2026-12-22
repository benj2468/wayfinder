---
# wf-65
title: 'feat(esp32): an ESP-NOW mesh link'
status: in-progress
type: feature
priority: normal
tags:
    - 'area::driver'
    - 'area::embedded'
    - 'effort::M'
created_at: 2026-09-28T04:44:26Z
updated_at: 2026-12-21T23:15:00Z
---

> Imported from GitLab wf-63, opened 2026-09-13.

The ESP32's mesh interface: a `LinkT` over **ESP-NOW**, the connectionless
Wi-Fi-PHY frame service `esp-radio` (0.18, formerly `esp-wifi`) exposes.

ESP-NOW is an unusually good fit for wayfinder's link abstraction, and worth
stating why: it is fire-and-forget with no connection state (exactly what
`LinkT` promises, see the minimal-link-abstraction rule), it addresses peers by
**6-byte MAC** — which is already wayfinder's `Mac` — and it supports the
broadcast address `ff:ff:ff:ff:ff:ff`, so an OGM flood is one send rather than a
per-peer fan-out. No pairing, no association, no IP.

## Seams to fill

- **`LinkT` adapter**, in the shape of `libs/nrf-ieee802154` (a board-agnostic
  driver crate) rather than inside the board binary, so a future S3/C6 gets it
  for free.
- **Fragmentation.** ESP-NOW caps a payload at **250 bytes**, well below
  `MAX_LINK_FRAME_LEN`, so this is a `libs/wayfinder-link-utils` consumer like
  `rylr998`, `blue` and `ieee802154` — 2-byte fragment header, 248 usable.
- **Peer bookkeeping.** ESP-NOW requires a peer be *added* before a unicast
  send; broadcast needs no peer. Deciding whether unicast registers peers
  lazily from OGM sightings or whether this link is broadcast-only at first is
  the design question. Broadcast-only would still route (BATMAN floods OGMs and
  the engine's seqno high-water mark is the loop guard), at the cost of every
  unicast becoming a broadcast.

## Risks

- **RAM.** The Wi-Fi stack is the largest single consumer on this part; it
  shares the budget with the routing tables sized in wf-64.
- **Payloads stay unencrypted**, which is wayfinder's model (authenticity and
  segregation, never confidentiality) — so ESP-NOW's own encryption is not
  needed, and enabling it would add per-peer key state for no stated guarantee.
- **Coexistence** with anything else wanting the radio, the way `blue` and
  `nrf-ieee802154` are mutually exclusive on the nRF's RADIO peripheral.

## Done when

Two ESP32s converge on each other's OGMs and pass a unicast, and the link
reports quality through the existing `LinkMetrics` path.

## Progress, 2026-12-21

Ben accepted design 38 with unicast. The link is built for the ESP32, S3 and
C6 (`libs/espnow-link`, `libs/wayfinder-esp/src/espnow.rs`) and compiles and
passes its host tests. **It has not run on a board.** What is left is design
38 §10's five board steps, starting with two ESPs in range, and with them this
bean's "done when".

Ben has no boards to hand, so those steps wait until some are available. The
commands are in the pull request's description. No command can send the unicast over 250
bytes that §10 first asked for: see wf-k7pz.

---

_Migrated from GitHub issue #65 (deleted after the move to beans, 2026-12-15), opened by benj2468._
