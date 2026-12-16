//! The management port's serve loop, for a byte stream that cannot report a
//! host going away.
//!
//! [`wayfinder_server::serve`] resets its framing only when the stream returns
//! an error. The ESP boards' streams never do when a host leaves: a UART has no
//! EOF, and `esp-hal`'s USB-Serial-JTAG `read` waits until it has a byte and
//! never returns `Ok(0)` or an error. So a client that died partway through a
//! request left `read_frame` holding the prefix, and the *next* client's
//! request was spliced onto it: answered as malformed, or read as an oversized
//! length, or left waiting for bytes only a later request would supply
//! (wf-7px7). Reconnecting did not resynchronise the board.
//!
//! [`serve_forever`] puts a deadline on every read instead. When the port has
//! been quiet for [`READ_DEADLINE_MS`], the read fails with a timeout, `serve`
//! returns, and the next `serve` starts a fresh frame. That costs an idle port
//! nothing, because between frames `serve` holds only buffers.
//!
//! Cancelling the read is safe when the stream's `read` is cancel-safe, which
//! `embedded-io-async` does not promise in general. It holds for both ESP
//! streams in `esp-hal` 1.2.1: the UART's `read_async` is documented
//! "Cancellation safe", and the USB-Serial-JTAG read copies what its FIFO
//! holds and returns before it ever awaits, so a cancelled read has taken no
//! bytes. Check that before serving another stream through this loop.
//!
//! Only `read` is safe. The UART overrides `read_exact` with
//! `read_exact_async`, which esp-hal documents as **not** cancellation safe,
//! because it drops the bytes it has already read. So the wrapper forwards
//! `read` alone and leaves `read_exact` to the trait's default loop over it.
//!
//! It lives here rather than in `libs/wayfinder-esp` so that it can be tested
//! on a host, and it is generic over [`DelayNs`] so that this crate still names
//! no time driver. A board passes its stream and `embassy_time::Delay`.
//!
//! The nRF does not use this. Its CDC-ACM class reports a disconnect, which
//! already ends a session cleanly.

use embassy_futures::select::Either;
use embassy_futures::select::select;
use embedded_hal_async::delay::DelayNs;
use embedded_io_async::ErrorKind;
use embedded_io_async::ErrorType;
use embedded_io_async::Read;
use embedded_io_async::Write;
use tracing::debug;
use tracing::trace;
use tracing::warn;
use wayfinder_server::EmbeddedQueryTx;
use wayfinder_server::FrameError;
use wayfinder_server::serve;

/// How long the port may stay quiet before a partly read frame is dropped.
///
/// Long enough that a host which is merely slow (a USB bulk packet delayed by
/// a busy hub, a UART bridge buffering a few milliseconds) is never cut off
/// mid-request. Short enough that the next client, which waits up to
/// `wayfinder-client`'s 10 s response deadline, finds the board resynchronised
/// well within it.
pub const READ_DEADLINE_MS: u32 = 1_000;

/// How long to wait after an error before reading again.
///
/// **This is not politeness. It is the only suspend point on the error path.**
/// `esp-hal`'s UART read drains its receive buffer synchronously and returns
/// a pending RX error *before its first await*, so a line with a
/// standing error (a floating U0RXD, or a host that opened the port at the
/// wrong baud) resolves `Ready(Err)` every time. Without a yield here this
/// loop never returns `Pending`, and since a board `join`s it with the router
/// on one task, the executor never polls the router again: the node keeps
/// power and keeps its port configured, but silently stops routing and
/// answering.
///
/// A read that hit [`READ_DEADLINE_MS`] skips it: that read already waited out
/// the deadline, and backing off on top would leave an idle port unread for a
/// tenth of every second, long enough to overrun a UART FIFO with a request
/// arriving at the time.
pub const RESET_BACKOFF_MS: u32 = 100;

/// The error a [`ReadDeadline`] read returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineError<E> {
    /// The stream itself failed.
    Stream(E),
    /// Nothing arrived for [`READ_DEADLINE_MS`].
    TimedOut,
}

impl<E: core::fmt::Debug> core::fmt::Display for DeadlineError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stream(e) => write!(f, "management port stream error: {e:?}"),
            Self::TimedOut => f.write_str("management port read deadline passed"),
        }
    }
}

impl<E: core::fmt::Debug> core::error::Error for DeadlineError<E> {}

impl<E: embedded_io_async::Error> embedded_io_async::Error for DeadlineError<E> {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Stream(e) => e.kind(),
            Self::TimedOut => ErrorKind::TimedOut,
        }
    }
}

/// A stream whose every `read` fails with [`DeadlineError::TimedOut`] after
/// `timeout_ms` with no byte. Writes pass straight through.
///
/// **Do not forward `read_exact`.** The default one loops over this `read`,
/// so a deadline only ever cancels the inner stream's `read`. Forwarding it
/// would cancel the ESP32 UART's `read_exact_async`, which loses the bytes it
/// has already taken (see the module docs).
struct ReadDeadline<'s, S, D> {
    stream: &'s mut S,
    delay: D,
    timeout_ms: u32,
}

impl<S: ErrorType, D> ErrorType for ReadDeadline<'_, S, D> {
    type Error = DeadlineError<S::Error>;
}

impl<S: Read, D: DelayNs> Read for ReadDeadline<'_, S, D> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        // The stream is polled first, so bytes that are already waiting win
        // over a deadline that expires in the same poll.
        match select(self.stream.read(buf), self.delay.delay_ms(self.timeout_ms)).await {
            Either::First(result) => result.map_err(DeadlineError::Stream),
            Either::Second(()) => Err(DeadlineError::TimedOut),
        }
    }
}

impl<S: Write, D> Write for ReadDeadline<'_, S, D> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.stream.write(buf).await.map_err(DeadlineError::Stream)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.stream.flush().await.map_err(DeadlineError::Stream)
    }
}

/// Serve management requests off `stream` forever, dropping any partly read
/// frame once the port has been quiet for [`READ_DEADLINE_MS`].
///
/// [`serve`] returns only on an error, and every error it can return concerns
/// the stream rather than this node: a deadline, a stream fault, or a length
/// prefix that desynchronised the framing. Each is recovered by starting the
/// next frame afresh, which is what the loop does. The alternative is a board
/// that answers once and then stays quiet until it is power-cycled.
///
/// `stream` must have a cancel-safe `read`. See the module docs.
pub async fn serve_forever<S, D>(stream: &mut S, delay: D, query_tx: &EmbeddedQueryTx<'_>) -> !
where
    S: Read + Write,
    D: DelayNs,
{
    let mut port = ReadDeadline {
        stream,
        delay,
        timeout_ms: READ_DEADLINE_MS,
    };
    loop {
        match serve(&mut port, query_tx).await {
            // The normal end of a session on a stream with no disconnect, and
            // what an idle port does once a second. Silent above `trace!`, and
            // no backoff: see [`RESET_BACKOFF_MS`].
            Err(FrameError::Io(DeadlineError::TimedOut)) => {
                trace!("management port idle past the read deadline: reset framing");
                continue;
            }
            // A stream error mid-frame (the ESP32's UART). Normal on a cable
            // that comes and goes, so it stays at `debug!`.
            Err(FrameError::UnexpectedEof | FrameError::Io(DeadlineError::Stream(_))) => {
                debug!("management port stream reset");
            }
            // A peer-supplied length prefix desynchronised the stream. Whatever
            // is on the other end of the cable can cause it, so it is not a
            // node-local fault and stays below `error!`.
            Err(FrameError::Oversized(len)) => {
                warn!(len, "management link reset: oversized frame");
            }
            // A zero-length prefix: the stream is carrying something that is
            // not framing (a break, or an idle line read as zero bytes), and
            // there is no marker to resynchronise on.
            //
            // **`trace!` and a backoff, not `debug!` and a retry.** The failure
            // that motivated the check delivers zero bytes *continuously*, so
            // re-entering at once spins at line rate, about 2,800 times a second
            // on the ESP32's UART at 115200. Without the backoff the flood moves
            // into the `GetLogs` ring, the only log sink these boards have, and
            // fills it while an operator is reading it to find out what is
            // wrong.
            Err(FrameError::Empty) => {
                trace!("management link reset: zero-length frame");
            }
            Ok(()) => unreachable!("serve only returns via an error"),
        }
        // See [`RESET_BACKOFF_MS`]: without this, a stream that fails without
        // awaiting would keep this loop from ever suspending.
        port.delay.delay_ms(RESET_BACKOFF_MS).await;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::cell::Cell;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::vec::Vec;

    use core::convert::Infallible;

    use embassy_futures::select::Either;
    use embassy_futures::select::select;
    use embassy_futures::yield_now;
    use embedded_hal_async::delay::DelayNs;
    use embedded_io_async::ErrorType;
    use embedded_io_async::Read;
    use embedded_io_async::Write;
    use prost::Message;
    use wayfinder_protos::wayfinder::v1alpha::NodeInfo;
    use wayfinder_protos::wayfinder::v1alpha::WayfinderRequest;
    use wayfinder_protos::wayfinder::v1alpha::WayfinderResponse;
    use wayfinder_protos::wayfinder::v1alpha::wayfinder_request::Request as ReqKind;
    use wayfinder_protos::wayfinder::v1alpha::wayfinder_response::Response as RespKind;
    use wayfinder_server::EmbeddedQueryChannel;

    use super::*;

    /// Virtual time: one poll of a [`VirtualDelay`] stands for this many
    /// nanoseconds, so [`READ_DEADLINE_MS`] is a known number of polls.
    const NS_PER_POLL: u32 = 100_000_000;

    /// How many polls [`READ_DEADLINE_MS`] lasts under [`VirtualDelay`].
    fn deadline_polls() -> u32 {
        READ_DEADLINE_MS * 1_000_000 / NS_PER_POLL
    }

    /// A [`DelayNs`] on a virtual clock: it completes after one poll per
    /// [`NS_PER_POLL`], waking itself in between so a single-threaded executor
    /// keeps polling the whole test.
    struct VirtualDelay;

    impl DelayNs for VirtualDelay {
        async fn delay_ns(&mut self, ns: u32) {
            for _ in 0..ns.div_ceil(NS_PER_POLL) {
                yield_now().await;
            }
        }
    }

    /// A stream standing in for a UART or a USB-Serial-JTAG port, neither of
    /// which ever reports EOF or an error when the host goes away.
    ///
    /// It delivers `first`, then has nothing to give for `stall` polls (the
    /// host has died, or is merely slow), then delivers `second` (the next
    /// client's bytes, or the rest of the slow one's). After that it is idle
    /// forever, as a port with nobody on it is.
    struct ScriptedPort {
        first: Vec<u8>,
        stall: u32,
        second: Vec<u8>,
        phase: u8,
        pos: usize,
        stalled: Rc<Cell<u32>>,
        written: Rc<RefCell<Vec<u8>>>,
    }

    impl ScriptedPort {
        fn new(first: &[u8], stall: u32, second: &[u8]) -> Self {
            Self {
                first: first.to_vec(),
                stall,
                second: second.to_vec(),
                phase: 0,
                pos: 0,
                stalled: Rc::new(Cell::new(0)),
                written: Rc::new(RefCell::new(Vec::new())),
            }
        }

        /// Copy up to 3 bytes of `src` from `pos`, to exercise the framing's
        /// partial-read loop; `None` once `src` is exhausted.
        fn take(src: &[u8], pos: &mut usize, buf: &mut [u8]) -> Option<usize> {
            let remaining = &src[*pos..];
            if remaining.is_empty() {
                return None;
            }
            let n = remaining.len().min(buf.len()).min(3);
            buf[..n].copy_from_slice(&remaining[..n]);
            *pos += n;
            Some(n)
        }
    }

    impl ErrorType for ScriptedPort {
        type Error = Infallible;
    }

    impl Read for ScriptedPort {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Infallible> {
            loop {
                match self.phase {
                    0 => match Self::take(&self.first, &mut self.pos, buf) {
                        Some(n) => return Ok(n),
                        None => {
                            self.phase = 1;
                            self.pos = 0;
                        }
                    },
                    1 if self.stalled.get() < self.stall => {
                        // The counter lives outside the future, so a read the
                        // deadline cancels does not restart the stall.
                        self.stalled.set(self.stalled.get() + 1);
                        yield_now().await;
                    }
                    1 => self.phase = 2,
                    2 => match Self::take(&self.second, &mut self.pos, buf) {
                        Some(n) => return Ok(n),
                        None => self.phase = 3,
                    },
                    _ => yield_now().await,
                }
            }
        }
    }

    impl Write for ScriptedPort {
        async fn write(&mut self, buf: &[u8]) -> Result<usize, Infallible> {
            self.written.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }

        async fn flush(&mut self) -> Result<(), Infallible> {
            Ok(())
        }
    }

    /// A `GetNodeInfo` request, length-prefixed the way `wayfinderctl` sends it.
    fn framed_get_node_info() -> Vec<u8> {
        let body = WayfinderRequest {
            request: Some(ReqKind::GetNodeInfo(Default::default())),
        }
        .encode_to_vec();
        let mut framed = (body.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&body);
        framed
    }

    fn node_info() -> WayfinderResponse {
        WayfinderResponse {
            response: Some(RespKind::NodeInfo(NodeInfo {
                node_id: std::vec![1, 2, 3, 4, 5, 6],
                ..Default::default()
            })),
        }
    }

    /// Run [`serve_forever`] over `port` against a stub router that answers
    /// every request with [`node_info`], until one whole response frame has
    /// been written. Returns that response and how many requests the router
    /// was handed.
    ///
    /// Bounded: a port that never gets a whole response out fails the test
    /// rather than hanging it.
    fn first_response(mut port: ScriptedPort) -> (WayfinderResponse, usize) {
        let written = Rc::clone(&port.written);
        let channel = EmbeddedQueryChannel::new();
        let (tx, rx) = channel.split();
        let requests = Cell::new(0usize);

        let router = async {
            loop {
                let request = rx.recv().await;
                assert!(
                    matches!(request.request, Some(ReqKind::GetNodeInfo(_))),
                    "only whole GetNodeInfo requests reach the router, got {request:?}"
                );
                requests.set(requests.get() + 1);
                rx.reply(node_info()).await;
            }
        };

        let client = async {
            for _ in 0..100_000 {
                let bytes = written.borrow().clone();
                if bytes.len() >= 4 {
                    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                    if bytes.len() >= 4 + len {
                        return WayfinderResponse::decode(&bytes[4..4 + len])
                            .expect("the board's reply decodes");
                    }
                }
                yield_now().await;
            }
            panic!("no whole response frame was written");
        };

        let serve = serve_forever(&mut port, VirtualDelay, &tx);
        let response = futures::executor::block_on(async {
            match select(serve, select(router, client)).await {
                Either::Second(Either::Second(response)) => response,
                Either::Second(Either::First(never)) => never,
                Either::First(never) => never,
            }
        });
        (response, requests.get())
    }

    /// wf-7px7: a client that dies partway through a request must not leave
    /// the board holding a prefix the next client's request is spliced onto.
    /// Once the port has been quiet past the read deadline the partial frame is
    /// dropped, and the next client's whole request is answered correctly.
    #[test]
    fn a_partial_frame_abandoned_past_the_deadline_does_not_corrupt_the_next_request() {
        let request = framed_get_node_info();
        // A client announced a 64-byte request (a `SetAuth`, say, longer than
        // one USB bulk packet) and died two bytes into the body. 64 is longer
        // than the next client's whole frame, so without a reset that frame
        // is swallowed as the rest of this body and never answered.
        let partial = [0, 0, 0, 64, 0x0a, 0x3e];
        assert!(request.len() < 64);

        let port = ScriptedPort::new(&partial, deadline_polls() * 10, &request);
        let (response, requests) = first_response(port);

        assert_eq!(
            response,
            node_info(),
            "the next client's request is answered as sent"
        );
        assert_eq!(
            requests, 1,
            "exactly the next client's request reached the router"
        );
    }

    /// The deadline is for a host that has gone away, not for a slow one: a
    /// request whose bytes pause for less than [`READ_DEADLINE_MS`] is read
    /// whole and answered.
    #[test]
    fn a_pause_shorter_than_the_deadline_mid_request_is_not_a_reset() {
        let request = framed_get_node_info();
        let (head, tail) = request.split_at(5);

        let port = ScriptedPort::new(head, deadline_polls() / 2, tail);
        let (response, requests) = first_response(port);

        assert_eq!(response, node_info());
        assert_eq!(requests, 1);
    }

    /// An idle port is the normal state of a board nobody is managing, and it
    /// now restarts `serve` every deadline. That must stay invisible: the first
    /// request after a long idle spell is answered.
    #[test]
    fn a_request_after_a_long_idle_spell_is_answered() {
        let port = ScriptedPort::new(&[], deadline_polls() * 25, &framed_get_node_info());
        let (response, requests) = first_response(port);

        assert_eq!(response, node_info());
        assert_eq!(requests, 1);
    }
}
