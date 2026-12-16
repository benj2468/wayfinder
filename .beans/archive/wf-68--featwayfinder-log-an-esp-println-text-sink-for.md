---
# wf-68
title: 'feat(wayfinder-log): an esp-println text sink for the ESP32'
status: completed
type: feature
priority: normal
tags:
    - 'area::embedded'
    - 'effort::S'
created_at: 2026-09-28T04:44:36Z
updated_at: 2026-09-28T04:44:38Z
---

> Imported from GitLab wf-66, opened 2026-09-13, closed 2026-09-15.

`libs/wayfinder-log` installs the subscribers on every target and feeds two
things: a bounded record ring that `GetLogs` serves, and a **text sink**. For
`target_os = "none"` that sink is RTT (`rtt.rs`), which needs a debug probe
speaking SWD/JTAG — the normal ESP32 bring-up has neither: it is a USB-serial
bridge and `esp-println`.

So on `bins/wayfinder-esp32` today, every `trace!`/`info!` the router emits goes
nowhere, while the crate's own `println!` works. The ring is target-independent
and already fine.

## Scope

A third facade beside `rtt.rs` and the host `subscriber` stack: an
`esp-println`-backed writer, selected by feature rather than by
`cfg(target_os = "none")` alone, since two `no_std` targets now want different
sinks. `SetLogLevel` must keep changing every sink at once, and the two standing
rules apply unchanged — no `max_level_*` features anywhere, and
`register_callsite` returning `Interest::sometimes()` so an already-hit line is
not frozen at startup verbosity.

## Note

This competes with wf-66 for UART0 on a dev board: `esp-println` writes to the
same port the management API would take. Whichever lands second should state
which UART it took and why.

## Done when

`RUST_LOG`-style filtering works on the board, `SetLogLevel` moves it at
runtime, and a `trace!` from inside the routing core appears on the serial
console.

---

_Migrated from GitHub issue [#68](https://github.com/benj2468/wayfinder/issues/68), opened by benj2468._
