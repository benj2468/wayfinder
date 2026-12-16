---
# wf-67
title: 'feat(esp32): persist identity and settings in flash'
status: completed
type: feature
priority: normal
tags:
    - 'area::auth'
    - 'area::embedded'
    - 'effort::M'
created_at: 2026-09-28T04:44:32Z
updated_at: 2026-09-28T04:44:34Z
---

> Imported from GitLab wf-65, opened 2026-09-13, closed 2026-09-15.

The ESP32 needs the same durable state every board has: its identity seed, its
membership certificate and trust anchor, and the `NodeRecord` the management API
writes through. Without it the board mints a new identity on every reset, so no
mesh membership survives a power cycle and wf-66's `SetAuth` is write-only.

`libs/wayfinder-storage` already has the whole abstraction —
`DurableStore`, `FlashStore<F>` over two alternating erase-pages, and
`Persisted` owning the mutate/persist/roll-back ordering. `FlashStore` wants an
`embedded_storage::nor_flash::NorFlash`, and `esp-storage`'s `FlashStorage`
provides one for the esp32 (4096-byte erase size).

## What makes this board different

- **No `memory.x` to carve from.** The nRF reserves the top two flash pages in
  its linker script; here the image layout is the **ESP-IDF partition table**
  (`esp-bootloader-esp-idf`, already linked). So the two pages have to come from
  a declared data partition, and the partition table becomes a committed
  artifact of the board crate. Getting this wrong means writing over the app.
- **Execute-in-place.** The ESP32 runs code from the same SPI flash being
  written, so an erase/write has to disable the cache and run from IRAM;
  `esp-storage` handles that, but it means a write is not free of timing
  consequences for the router loop — worth a note where the store is called.

## Seams to fill

- `FlashStore` construction at an erase-aligned `base_offset` inside a reserved
  partition, plus the partition table CSV committed next to `memory.x`'s
  equivalent.
- `wayfinder_embedded_driver::identity` for the seed, the same way the nRF
  board does it (FICR-derived there; here the eFuse MAC is the natural
  equivalent for a first-boot `Mac`).

## Done when

A board enrolled over wf-66 still holds its certificate after a power cycle,
and a torn write mid-save leaves the previous blob readable (the property
`FlashStore`'s A/B pages exist for).

---

_Migrated from GitHub issue [#67](https://github.com/benj2468/wayfinder/issues/67), opened by benj2468._
