---
# wf-77
title: 'drivers: a malformed frame from any sender latches a LinkErrors alarm'
status: completed
type: task
created_at: 2026-09-28T04:45:07Z
updated_at: 2026-09-28T04:45:09Z
---

> Imported from GitLab wf-75, opened 2026-09-26, closed 2026-09-27.

When a reassembled frame fails `decode_frame` (for example, a single-fragment packet shorter than a `LinkFrame` header), the `LinkT::recv` implementations return `Err(InvalidPacket)`. `wayfinder-driver-core::handle_link_result` turns any recv `Err` into an `alarm!(LinkErrors, Interface(n))`.

So anyone in radio range can keep an interface's `LinkErrors` alarm permanently latched, hiding real link faults behind it. For LoRa, a sender only needs to know or guess the one-byte `net_id`.

This is not one board's bug. It's the same in `lora-link`'s WL55 adapter (`bins/wayfinder-wl55jc/src/radio.rs`), `rylr998` and `nrf-ieee802154`, so it wants one decision across all of them:

- **(a)** Adapters drop malformed completed frames at `trace!("drop: …")` and keep looping, so a recv `Err` always means a local fault.
- **(b)** A distinct `LinkError` variant for peer-caused parse failures, which `handle_link_result` does not alarm on.

Option (b) keeps the policy in one place.

---

_Migrated from GitHub issue [#77](https://github.com/benj2468/wayfinder/issues/77), opened by benj2468._
