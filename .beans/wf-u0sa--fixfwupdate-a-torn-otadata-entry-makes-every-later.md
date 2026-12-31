---
# wf-u0sa
title: 'fix(fwupdate): a torn otadata entry makes every later esp32 update report success and never boot'
status: completed
type: bug
priority: normal
tags:
    - area::embedded
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:26:42Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `an_update_after_a_torn_otadata_entry_is_booted` in `libs/wayfinder-fwupdate/src/esp_ota_tests.rs`.

**Where.** `libs/wayfinder-fwupdate/src/esp_ota.rs`: `selection` (168), `arm` (217), `next_entry` (279).

The bootloader ignores an entry with a bad CRC. Our code and `esp-bootloader-esp-idf` 0.5.0 compare only sequence numbers.

**Case.** Power fails while `arm` rewrites an entry, leaving a high, odd sequence number and a bad CRC. The bootloader boots the other slot, while `arm` believes the staging slot is selected and only sets its state. Each later push succeeds and never boots, until a cable reflash.

**Smallest fix.** Treat an entry whose CRC does not match as erased. Add a torn-entry test: `a_power_loss_inside_arm_never_boots_the_staged_image_confirmed` models only cuts between whole writes.

## Summary of Changes

`EspOtaHandshake` gives the library a view of the flash in which an `otadata` entry whose CRC does not match reads as erased, as the bootloader treats it. The test covers a torn never-used entry, a torn `Valid` one and a torn `Aborted` one.
