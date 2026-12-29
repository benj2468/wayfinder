---
# wf-e8g2
title: 'feat(esp32c6): an 802.15.4 mesh link'
status: todo
type: feature
priority: normal
tags:
    - area::driver
    - area::embedded
    - effort::M
created_at: 2026-12-29T14:53:13Z
updated_at: 2026-12-29T14:53:13Z
---

The ESP32-C6 firmware has no mesh medium. Give it a LinkT over its built-in 802.15.4 radio.

## Scope

- A driver crate in the shape of `libs/nrf-ieee802154`, not code in the board binary, so another 802.15.4 part can reuse it.
- Wire format and fragmentation from `libs/ieee802154`, unchanged, so it interoperates with the nRF52840 boards.
- `recv` must be cancel-safe: await a queue fed by the radio task.
- `fan_out` is broadcast, as on the nRF link.
- Add the variant to the `MeshLink` enum in `libs/wayfinder-esp` and wire it in `bins/wayfinder-esp32c6`.

## Open questions

- Which Rust API drives the C6 radio alongside `esp-hal` and `esp-rtos`, and whether its version matches ours.
- What RSSI/LQI it reports, and how that maps to `LinkMetrics` (see wf-58).
- RAM, flash and stack cost against the C6 budget.

## Not in scope

Coexistence with Wi-Fi/ESP-NOW or BLE.

## Done when

A C6 and an nRF52840 converge on each other's OGMs and pass a unicast both ways.
