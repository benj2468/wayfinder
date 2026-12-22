---
# wf-t5mx
title: 'fix(rylr998): the client ignores its timeout, so a silent module hangs a board and the cli'
status: todo
type: bug
priority: normal
tags:
    - area::driver
    - area::embedded
created_at: 2026-12-22T05:10:00Z
updated_at: 2026-12-22T05:10:00Z
---

🤖 **firmware-engineer**: left over from wf-l8qt. Found by reading the code; not reproduced on a board.

`RylrClient::set_timeout` stores a value that nothing reads, because the crate is `no_std` and has no timer. wf-l8qt bounds the waits in the Linux node's link. Three other callers still wait forever for a reply that never comes:

- `bins/wayfinder-stm32f411`, whose driver loop awaits each send, so the whole relay would stall until it is reset.
- `bins/rylr998-cli`, where `--timeout-secs` has no effect.
- `libs/wayfinder-hil/src/radio.rs`, which sets a `COMMAND_TIMEOUT` that does nothing.

**A likely fix.** Give `RylrClient` a sleep function from its caller, as `wayfinder_embedded_driver::Clock` does, and apply the timeout in `expect`. `AT+SEND` needs longer than the other commands, by the packet's airtime (`max_airtime` in `libs/wayfinder-driver/src/rylr998.rs`).
