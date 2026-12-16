//! The management port: `wayfinder-server`'s embedded framing over whatever
//! byte stream the board hands in.
//!
//! This is how an ESP board is observed and enrolled at all. `wayfinder-tui`,
//! `wayfinderctl --serial <port>` and `wayfinder-web` all speak the same
//! length-delimited prost envelope, and [`wayfinder_server::serve`] is already
//! transport-agnostic over any `embedded_io_async` stream — so this file is a
//! retry loop and nothing else. No new protocol.
//!
//! # Which stream, per part
//!
//! The board chooses, because the parts differ in exactly this:
//!
//! - **The original ESP32 has no USB peripheral at all.** A dev board's USB
//!   socket is an external CP2102/CH340 bridge wired to UART0, so its stream is
//!   `esp_hal::uart::Uart`.
//! - **The S3 and C3 have an on-die USB-Serial-JTAG controller**, which
//!   enumerates as a CDC-ACM port with no bridge and no UART spent, and carries
//!   the JTAG `probe-rs` attaches through on the same cable. Their stream is
//!   `esp_hal::usb::usb_serial_jtag::UsbSerialJtag`.
//!
//! The host sees a serial port either way. What neither gives the board is a
//! notion of a session: unlike the nRF's CDC-ACM class there is no
//! `wait_connection` here and no disconnect event, so the port is simply always
//! open and whether anything is listening is unknowable from this end.
//!
//! # The stream carries the management API, and nothing else
//!
//! A boot banner or a log line interleaved with a length-delimited frame
//! desynchronises the framing. So a board must not point a text sink at the
//! stream it hands this loop — its records go to the `GetLogs` ring and are read
//! back over this same port with `wayfinderctl logs`.
//!
//! # Authentication
//!
//! Unauthenticated, **by decision rather than by omission** — the same posture
//! `libs/wayfinder-hil` records for the nRF's mgmt port (#59). Physical access
//! to the cable is the boundary. Do not add a network-reachable transport on
//! top of this without revisiting that.

use embassy_time::Duration;
use embassy_time::Timer;
use embedded_io_async::Read;
use embedded_io_async::Write;
use tracing::debug;
use tracing::trace;
use tracing::warn;
use wayfinder_server::EmbeddedQueryTx;
use wayfinder_server::FrameError;
use wayfinder_server::serve;

/// How long to wait after a reset before reading again.
///
/// **This is not politeness, it is the only suspend point on the error path.**
/// `esp-hal`'s UART `read_exact_async` drains its receive buffer synchronously
/// and returns a pending RX error *before its first await*, so a line with a
/// standing error — a floating U0RXD, or a host that opened the port at the
/// wrong baud — resolves `Ready(Err)` every time. Without a yield here this
/// loop never returns `Pending`, and since a board `join`s it with the router
/// on one task, the executor never gets to poll the router again: the node
/// keeps power, keeps its port configured, and silently stops routing and
/// answering. The nRF's equivalent loop has the same backstop for the same
/// reason, and it costs a stream that cannot fail this way nothing.
///
/// Long enough that a stuck line costs a handful of wake-ups a second rather
/// than thousands, short enough that a real client arriving right after a reset
/// is not kept waiting.
const RESET_BACKOFF: Duration = Duration::from_millis(100);

/// Serve management requests off `stream` forever.
///
/// [`serve`] only returns by error, and every error it can return is about the
/// stream rather than about this node: a host that closed its end mid-frame, or
/// a length prefix that desynchronised the framing. Both are recoverable by
/// starting the next frame afresh, which is what looping does — the alternative
/// is a board that answers once and then goes quiet until it is power-cycled.
pub async fn serve_forever<S>(stream: &mut S, query_tx: &EmbeddedQueryTx<'_>) -> !
where
    S: Read + Write,
{
    // Commit whatever the boot ROM left in the stream's transmit path, before
    // the first frame rather than inside it.
    //
    // On USB-Serial-JTAG the ROM prints its boot banner into the IN endpoint,
    // and the last partial packet of it is only sent when something sets
    // `WR_DONE` — which, left alone, is this loop's first reply. Those bytes
    // then arrive *in front of* the first response, after the client's
    // connect-time drain has finished, and the client reads banner text as a
    // length prefix: every first request after a reset failed with `frame size
    // too big`, measured on the rig's S3. Flushed here, they go out with no
    // request pending, and the next client's drain discards them like the
    // rest of the banner. This waits until a host reads, which is harmless: it
    // only delays the management port, which has no client until then anyway,
    // and the router runs beside it. On a UART the flush is immediate.
    if stream.flush().await.is_err() {
        debug!("management port: flushing boot output failed");
    }
    loop {
        match serve(stream, query_tx).await {
            // A UART error mid-frame (the ESP32). Normal on a cable that comes
            // and goes, so it stays at `debug!`.
            //
            // **Neither stream reports a host that went away.** A UART has no
            // EOF, and esp-hal's USB-Serial-JTAG `read` never returns `Ok(0)`
            // or an error — so on the S3 this arm is unreachable, and a client
            // that dies *mid-request* leaves `read_frame` holding a partial
            // frame that the next client's bytes are spliced onto. Nothing here
            // times that out yet: wf-vd9r.
            Err(FrameError::UnexpectedEof | FrameError::Io(_)) => {
                debug!("management port stream reset");
            }
            // A peer-supplied length prefix desynchronised the stream —
            // reachable by whatever is on the other end of the cable, not a
            // node-local fault, so it stays below `error!`.
            Err(e @ FrameError::Oversized(_)) => {
                warn!(?e, "management link reset: oversized frame");
            }
            // A zero-length prefix: the stream is carrying something that is
            // not framing (a break, or an idle line read as zero bytes), and
            // there is no marker to resynchronise on. Reset rather than answer
            // it — see `read_frame`.
            //
            // **`trace!` and a backoff, not `debug!` and a retry.** This arm is
            // reached by whatever is on the other end of the cable, and the
            // failure mode that motivated the check delivers zero bytes
            // *continuously* — so re-entering immediately spins at line rate,
            // ~2,800 times a second on the ESP32's UART at 115200. Refusing the frame already
            // stops the flood on the wire; without the backoff the flood just
            // moves into the `GetLogs` ring, which on these boards is the only
            // log sink there is, filling it with this line exactly when an
            // operator is reading it to find out what is wrong. CLAUDE.md's
            // logging rules put remote-reachable hot paths at `trace!` for
            // this reason.
            Err(FrameError::Empty) => {
                trace!("management link reset: zero-length frame");
            }
            Ok(()) => unreachable!("serve only returns via an error"),
        }
        // Every arm, not just the noisy one: see [`RESET_BACKOFF`]. Neither
        // stream has a `wait_connection` to block on the way the nRF's CDC-ACM
        // port does, so if this loop does not suspend, nothing in it ever will.
        Timer::after(RESET_BACKOFF).await;
    }
}
