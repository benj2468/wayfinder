---
# wf-76
title: 'wl55jc: bound the radio''s transmit wait and busy-wait so a radio fault cannot freeze the node'
status: completed
type: task
created_at: 2026-09-28T04:45:05Z
updated_at: 2026-10-18T19:35:14Z
---

> Imported from GitLab wf-74, opened 2026-09-26.

Found in review of the WL55 relay (branch `bjc/wl55jc-relay`). Deferred there because the fix changes timing behaviour on hardware nobody can currently flash (design 25 §2.3).

**Two unbounded waits, either of which freezes the whole node with LD2 still lit:**

- **Transmit has no deadline.** `lora-phy`'s `do_tx` sends `SetTx` with timeout 0 (the radio's own TX timeout disabled), and `LoRa::tx()` loops on `await_irq` with no deadline. If TxDone never arrives (TCXO/PA fault, lost IRQ edge), `radio_task` hangs in `tx()`, `TX_DONE` is never signalled, and `LoraLink::send`, and with it the driver loop, waits forever.
- **`Stm32wlInterfaceVariant::wait_on_busy` spins with no bound and no `.await`.** On a single thread-mode executor a stuck `RFBUSYS` starves every task, including the driver.

There is no watchdog in the image.

**Suggested shape:**
- `with_timeout(time_on_air × 2 + margin)` around the transmit. On timeout: standby or re-init, signal failure, `warn!`.
- Bound `wait_on_busy` by elapsed time and return `RadioError::Busy`, so it reaches the RX-backoff path that now exists.
- Consider the IWDG as a backstop.

Needs a board that answers on SWD to validate.

---

_Migrated from GitHub issue [#76](https://github.com/benj2468/wayfinder/issues/76), opened by benj2468._
