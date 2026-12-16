---
# wf-22
title: 'fix(wayfinder-nrf): verify or remove the unexplained 1s sleep before BLE bring-up'
status: completed
type: bug
priority: low
tags:
    - 'area::embedded'
    - 'effort::S'
created_at: 2026-09-28T04:40:26Z
updated_at: 2026-09-28T04:40:30Z
---

> Imported from GitLab wf-20, opened 2026-08-27, closed 2026-09-12.

## Summary

`libs/wayfinder-nrf/src/node.rs:225` sleeps `Timer::after_secs(1)` between
`bring_up_rylr` and `Softdevice::enable`, under a `TODO` (line 220) that
suspects a race between SoftDevice enable and RYLR998 UART bring-up. The theory
was never verified and no root cause was recorded — it is a permanent one-second
boot cost on every board, every boot, defending against something nobody has
measured.

## Why it is still there

Flagged by an `mr-review` skeptic pass on `claude/dongle-and-comment-reduction`
(2026-08-05). The call at the time was to leave it in and track verification as
follow-up rather than investigate inline.

## What's needed

- [ ] On real hardware, instrument the actual ordering: log SoftDevice-enable
      completion against RYLR UART readiness.
- [ ] Then either fix the real ordering dependency (await the condition instead
      of a wall-clock guess) or delete the sleep.

**Do not remove it blind.** The comment's warning — "don't remove without
confirming BLE bring-up stays reliable" — stands until that measurement exists.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Closing: the sleep is gone, and not by being removed blind.

`24bb722` ("feat(nrf): carry the mesh over IEEE 802.15.4 and drop the SoftDevice") removed the thing the sleep was guarding. There is no `Softdevice::enable` on either nRF board any more, so the suspected race has no second party. `libs/wayfinder-nrf/src/node.rs:277-282` records exactly that, in place of the old `TODO`:

> The 1s sleep that used to sit here is gone with the SoftDevice it was guarding: it was an unconfirmed workaround suspected of papering over a `Softdevice::enable` race against the RYLR998 UART bring-up above. There is no longer an enable to race. If bring-up turns out to be flaky without it, that is a real bug to find rather than a delay to restore.

So the "do not remove it blind" condition is satisfied by the guarded party ceasing to exist rather than by the measurement the issue asked for — the measurement is no longer meaningful. Both boards have since come up repeatedly over 802.15.4 with no bring-up flakiness, including under the HIL suite's repeated attach/reset tests (`libs/wayfinder-hil/tests/resilience.rs`).

---

_Migrated from GitHub issue [#22](https://github.com/benj2468/wayfinder/issues/22), opened by benj2468._
