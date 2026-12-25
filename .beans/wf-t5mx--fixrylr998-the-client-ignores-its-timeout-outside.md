---
# wf-t5mx
title: 'fix(rylr998): the client ignores its timeout, so a silent module hangs a board and the cli'
status: completed
type: bug
priority: normal
tags:
    - area::driver
    - area::embedded
created_at: 2026-12-22T05:10:00Z
updated_at: 2026-12-24T19:31:17Z
---

🤖 **firmware-engineer**: left over from wf-l8qt. Found by reading the code; not reproduced on a board.

`RylrClient::set_timeout` stores a value that nothing reads, because the crate is `no_std` and has no timer. wf-l8qt bounds the waits in the Linux node's link. Three other callers still wait forever for a reply that never comes:

- `bins/wayfinder-stm32f411`, whose driver loop awaits each send, so the whole relay would stall until it is reset.
- `bins/rylr998-cli`, where `--timeout-secs` has no effect.
- `libs/wayfinder-hil/src/radio.rs`, which sets a `COMMAND_TIMEOUT` that does nothing.

**A likely fix.** Give `RylrClient` a sleep function from its caller, as `wayfinder_embedded_driver::Clock` does, and apply the timeout in `expect`. `AT+SEND` needs longer than the other commands, by the packet's airtime (`max_airtime` in `libs/wayfinder-driver/src/rylr998.rs`).

## Summary of Changes

The client has no timer, so `set_timeout` is gone and each caller bounds its own wait. The STM32F411 relay wraps its link in `wayfinder_embedded_driver::SendTimeout` and gives setup 3 s; `rylr998-cli --timeout-secs` works; the HIL radio bounds its setup and sends. The airtime rule the Linux node used is now `rylr998::send_limit`, shared by all of them. Not run on a board.

Called from:

- `bins/wayfinder-stm32f411/src/main.rs:214` wraps the link in `SendTimeout`, and `:252` hands it to the driver loop.
- `bins/rylr998-cli/src/main.rs:28` runs the command within `--timeout-secs`.
- `libs/wayfinder-hil/src/radio.rs:103` bounds the setup, and `:139` a send.
