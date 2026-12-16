---
# wf-58
title: 'nrf-ieee802154: LinkMetrics::quality is the raw hardware LQI, not a normalized score'
status: completed
type: task
created_at: 2026-09-28T04:43:36Z
updated_at: 2026-09-28T04:43:39Z
---

> Imported from GitLab wf-56, opened 2026-09-07, closed 2026-09-11.

`libs/nrf-ieee802154` is the **only** driver in the workspace that sets
`LinkMetrics::quality` to `Some`, and it sets it to `Packet::lqi()` — the raw
byte the nRF52840's hardware appends after the payload (its correlator
indicator).

`wayfinder::link_quality::normalize_quality` returns a `Some` **verbatim**, on
the stated grounds that "the driver has already done the mapping". This driver
has not. `blue` and `rylr998` both leave the field `None` and pass RSSI/SNR, so
the normalizer maps them onto `0..=255` itself.

Nordic's own 802.15.4 driver scales the hardware value before presenting it as
an 802.15.4 LQI.

## Why it is not cosmetic

`CentralRouter` uses the smoothed link quality to **clamp an OGM's advertised
TQ** — a node may not claim a path better than the link it measures. An
under-scaled quality therefore suppresses TQ on *every* path through this
radio, and would lose to a BLE or LoRa link on a multi-radio node even when
802.15.4 is the better path.

## Observed

Two nRF52840s at desk range report link quality ~49-67 on `dot15d4`. A BLE link
between the same two boards previously reported 255 — but 255 is simply where
`normalize_quality`'s RSSI curve saturates (`-50 dBm`), so the two numbers are
not comparable at all. Design 19 §12.3 recorded the symptom and attributed it
to "different scales"; the mechanism is narrower than that.

## Two things to check before multiplying by something

1. **Confirm the factor against the nRF52840 Product Specification.** Nordic's
   driver scales the hardware CI; the constant should come from the PS, not
   from a guess.
2. **The link genuinely is not perfect.** Design 19 §12.4 measures 5%
   single-fragment loss at desk range, so part of that reading is honest. The
   cheap discriminator is to move the boards well apart and watch the value: if
   it does not fall, it is saturated and unscaled.

Also worth deciding as part of this: whether `normalize_quality`'s "a `Some` is
already mapped" contract is the right one, or whether drivers should hand over
raw physical-layer measurements and let one place own the mapping. Today the
contract is easy to satisfy incorrectly and nothing catches it.

## Provenance

Predates `bjc/802154-nrf-link` — `quality: Some(self.rx_packet.lqi())` is on
`main` and has been since the driver was written. What that branch changed is
that a board now actually links the driver, so the issue went from dormant to
live. Found while reviewing MR GitLab !182; recorded there in design 19 §12.6 and in
the driver's own docs.

---

_Migrated from GitHub issue [#58](https://github.com/benj2468/wayfinder/issues/58), opened by benj2468._
