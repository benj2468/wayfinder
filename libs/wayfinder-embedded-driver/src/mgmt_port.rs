//! The management port's serve loop, for a byte stream that cannot report a
//! host going away.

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
