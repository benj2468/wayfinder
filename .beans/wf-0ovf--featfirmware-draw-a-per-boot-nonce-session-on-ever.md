---
# wf-0ovf
title: 'feat(firmware): draw a per-boot nonce session on every board and seed the router (design 51 §4.4)'
status: completed
type: task
priority: high
tags:
    - area::auth
    - area::firmware
created_at: 2026-12-21T05:29:16Z
updated_at: 2026-12-24T03:45:00Z
blocking:
    - wf-qnp6
---

Part of wf-qnp6. The core (SessionEntropy, CentralRouter::seed_session, the session moves) landed with the host and simulator seeding it. The boards do not seed yet, so their challenge nonces still repeat after every reboot.

Per design 51 §4.4's table:
- wayfinder_embedded_driver::Driver::seed_session, a one-line forward to the router.
- libs/wayfinder-nrf: identity::resolve draws 32 more bytes from RNG on every boot (never stored, never derived from the seed) and returns them beside the identity; node.rs seeds after Driver::init_with_capacities.
- libs/wayfinder-esp: the same from the SAR-ADC TRNG; the ESP32, ESP32-S3 and ESP32-C6 mains seed. Check both Xtensa boards with just build-esp32 / build-esp32s3.
- bins/wayfinder-wl55jc: identity::resolve draws from RNG; build_node seeds before restore_node.
- STM32F411: no RNG and no credential, no change.

Every board then reports nonce_session_seeded() == true, which is what the fail-closed bean waits for.

## Progress

- `Driver::seed_session` and the STM32WL55 relay's per-boot draw are done
  (`agent/security/wl55-nonce-session`). Left: the nRF52840 DK and dongle
  (`libs/wayfinder-nrf`) and the three ESP boards (`libs/wayfinder-esp`),
  which were held back because #454 and #455 edit the same files.

## Summary of Changes

The nRF52840 DK and dongle and the ESP32, ESP32-S3 and ESP32-C6 now draw 32
bytes from their random source on every boot and seed the router before the
stored credential is restored. The session travels inside each `Identity`
(`take_session`), so no bring-up signature changed and this did not have to
wait for #454 and #455. Every board that can hold a credential now seeds; the
STM32F411 has no random source and no credential, and is unchanged. Not run on
a board.
