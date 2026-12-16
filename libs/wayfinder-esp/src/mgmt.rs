//! The management port: `wayfinder-server`'s embedded framing over whatever
//! byte stream the board hands in.
//!
//! This is how an ESP board is observed and enrolled at all. `wayfinder-tui`,
//! `wayfinderctl --serial <port>` and `wayfinder-web` all speak the same
//! length-delimited prost envelope, and [`wayfinder_server::serve`] is already
//! transport-agnostic over any `embedded_io_async` stream — so this file only
//! hands the board's stream and clock to the shared serve loop. No new
//! protocol.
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
//! That is why the loop is
//! [`wayfinder_embedded_driver::mgmt_port::serve_forever`], which puts a
//! deadline on every read: a client that dies partway through a request would
//! otherwise leave a partial frame that the next client's request is spliced
//! onto (wf-7px7). Its cancel-safety argument rests on both streams above
//! copying their FIFO before their first await; a third stream needs the same
//! check.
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

use embassy_time::Delay;
use embedded_io_async::Read;
use embedded_io_async::Write;
use wayfinder_server::EmbeddedQueryTx;

/// Serve management requests off `stream` forever, on `embassy-time`'s clock.
///
/// See [`wayfinder_embedded_driver::mgmt_port::serve_forever`] for the reset
/// policy: a partial frame is dropped after the port has been quiet for
/// [`READ_DEADLINE_MS`](wayfinder_embedded_driver::mgmt_port::READ_DEADLINE_MS),
/// and every error path backs off before reading again.
pub async fn serve_forever<S>(stream: &mut S, query_tx: &EmbeddedQueryTx<'_>) -> !
where
    S: Read + Write,
{
    wayfinder_embedded_driver::mgmt_port::serve_forever(stream, Delay, query_tx).await
}
