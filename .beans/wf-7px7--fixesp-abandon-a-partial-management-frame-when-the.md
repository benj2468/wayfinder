---
# wf-7px7
title: 'fix(esp): abandon a partial management frame when the client goes quiet'
status: completed
type: bug
priority: normal
tags:
    - area::embedded
    - effort::S
created_at: 2026-12-16T05:50:11Z
updated_at: 2026-12-16T08:55:32Z
---

`libs/wayfinder-esp`'s `serve_forever` resets the framing only when `serve` returns an error, and on the ESP boards' streams that never happens because a host went away:

- **ESP32, UART0**: a UART has no EOF.
- **ESP32-S3, USB-Serial-JTAG**: esp-hal 1.2.1's `read_async` loops until it has a byte. It never returns `Ok(0)` or `Err`, and its writes always return `Ok`.

So when a client dies mid-request (for example a `SetAuth` longer than one 64-byte bulk packet, killed or unplugged partway), `read_frame` keeps the prefix plus part of the body. The next client's request is spliced onto it: the reply is "malformed" to a valid request, or there is an `Oversized` reset, or the device parks waiting for bytes only a *later* request supplies. The client sees 10 s `RESPONSE_DEADLINE` timeouts. Reconnecting does not resynchronise the device, and nothing on the device records why. The nRF does not have this problem, because its CDC-ACM class has `wait_connection` and a disconnect.

Found by the silent-failure review of PR #367. That PR fixed the misleading comment and left the behaviour as it was.

## Likely fix

Wrap the stream in a read deadline: each `read` times out after about 1 s, returning a timeout error, and `serve_forever` treats a timeout as a silent reset (no log at all, or `trace!`). Resetting an *idle* session costs nothing, because `serve` holds only buffers between frames, and both esp-hal read paths drain their FIFO synchronously before awaiting, so cancelling a read loses no bytes. Put the wrapper where it can be host-tested (`wayfinder-server`'s embedded side, over an `embassy-time` mock driver), not in `wayfinder-esp`, which no host can build.

## Done when

- a host test feeds a partial frame, waits past the deadline, then sends a whole request, and gets a correct reply;
- both ESP boards serve through the wrapper.

## Summary of Changes

The ESP serve loop moved into `libs/wayfinder-embedded-driver` as
`mgmt_port::serve_forever`, generic over `embedded_hal_async::delay::DelayNs`.
It wraps the board's stream in a read deadline (`READ_DEADLINE_MS`, 1 s). When
the port has been quiet that long, `serve` returns a timeout and the next one
starts a fresh frame, with no backoff and no log above `trace!`.
`libs/wayfinder-esp`'s `serve_forever` now passes its stream and
`embassy_time::Delay` to it, so both ESP boards serve through the wrapper.
Host tests cover a partial frame abandoned past the deadline (red without the
deadline), a pause shorter than the deadline, and a request after a long idle
spell. The wrapper forwards only `read`: esp-hal's UART `read_exact` override is
not cancel-safe, and its `read` is.
