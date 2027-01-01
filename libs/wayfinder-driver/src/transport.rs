//! Frame transports: the [`FrameIo`] byte-pipe every simple carrier is hidden
//! behind, the [`LinkT`] mesh-interface trait the driver speaks to, and the
//! [`Link`] adapter that turns a [`FrameIo`] into a point-to-point [`LinkT`].
//!
//! Two layers, deliberately:
//!
//! * [`FrameIo`] is the dumb message-oriented byte pipe — one `recv`/`send`
//!   moves exactly one whole frame.  Both the local host device (a TUN/TAP) and
//!   each point-to-point mesh carrier (a `UnixDatagram`, `UdpSocket`, an
//!   in-process channel, …) are this shape.
//! * [`LinkT`] is one *mesh interface*.  A point-to-point carrier gets a
//!   [`LinkT`] for free via the blanket [`Link`] adapter, which ignores the
//!   destination and frames `[dst][src][protocol][payload]` onto the pipe.  A
//!   multi-access or self-routing carrier (UDP multicast, a radio whose mesh
//!   "appears as a single switch") instead implements [`LinkT`] directly and
//!   uses the destination MAC handed to [`send`](LinkT::send) to make its own
//!   delivery decision.  The driver only ever holds `Box<dyn LinkT>`, so a
//!   single interface set can mix both kinds.

use wayfinder::interfaces::frame::LinkFrame;
use wayfinder::interfaces::frame::LinkFrameData;
use wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN;
use wayfinder::interfaces::frame::Mac;
use wayfinder::interfaces::link::LinkError;
use wayfinder::interfaces::link::LinkMetrics;
use wayfinder::link::LinkT;
use wayfinder::link::Received;
use zerocopy::FromBytes;

use interfaces::wire::frame_into_buf;

/// A message-oriented async byte pipe: read/write whole frames, one per call.
///
/// Implemented by every concrete point-to-point carrier a [`Link`] (or the
/// driver's local host device) can sit on — a kernel TUN/TAP device, a
/// `UnixDatagram`, a `UdpSocket`, an in-process channel — and by test fakes, so
/// the driver can be exercised without real hardware.
#[cfg_attr(feature = "std", async_trait::async_trait)]
pub trait FrameIo: Send + Sync {
    /// Receive one frame from the transport into `buf`, returning its length.
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize>;
    /// As [`recv`](Self::recv), for a host device that may name the node a
    /// frame is for: with `Some`, `buf` holds no Ethernet frame but a payload
    /// to unicast to that node as it is. A wrapper must forward this.
    async fn recv_to(&self, buf: &mut [u8]) -> std::io::Result<(usize, Option<Mac>)> {
        Ok((self.recv(buf).await?, None))
    }
    /// Write one whole frame to the transport, returning the number of bytes
    /// written.
    async fn send(&self, buf: &[u8]) -> std::io::Result<usize>;
}

/// What a failed socket send means for the link: a full queue in the kernel is a
/// link with too much to send, and anything else is a link that is not working.
///
/// Only the second is worth a line in the log each time. The router counts both,
/// and raises an alarm if either lasts.
pub(crate) fn send_error(error: &std::io::Error) -> LinkError {
    let full = error.kind() == std::io::ErrorKind::WouldBlock
        || error.raw_os_error() == Some(libc::ENOBUFS);
    if full {
        tracing::trace!("drop: the socket's send queue is full");
        LinkError::MediumBusy
    } else {
        tracing::warn!(?error, "link send failed");
        LinkError::Io
    }
}

/// A local host-facing egress that carries nothing: `recv` parks forever and
/// `send` accepts and discards.
///
/// The local device of a node that bridges no host traffic at all — a
/// certificate authority reached only over the management API, which has no
/// TAP device to create and no NIC to bind, and on a cloud host would not be
/// granted the `CAP_NET_ADMIN`/`/dev/net/tun` access to create one anyway.
/// Such a node still runs a full [`Driver`](crate::Driver): it holds an
/// identity, answers management queries and issues certificates; it simply has
/// no host-side traffic to move.
///
/// `recv` parks rather than returning `Ok(0)` deliberately. A zero-length read
/// is how a real device reports end-of-file, and the driver's local-device arm
/// would treat it as a readable device with an empty frame and spin. Parking
/// leaves that `select!` arm permanently unready, which is what "there is no
/// local device" actually means.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullEgress;

#[cfg_attr(feature = "std", async_trait::async_trait)]
impl FrameIo for NullEgress {
    async fn recv(&self, _buf: &mut [u8]) -> std::io::Result<usize> {
        std::future::pending().await
    }
    async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
}

/// Forwards to the boxed value, so a caller that must pick one concrete
/// [`FrameIo`] carrier at runtime (e.g. `wayfinder-tap` choosing between a TAP
/// device and a raw-L2 NIC egress from config) can erase the choice to
/// `Box<dyn FrameIo>` and hand the driver one uniform type — the same role
/// `DynLinkT` plays for the mesh-link side.
#[cfg_attr(feature = "std", async_trait::async_trait)]
impl FrameIo for Box<dyn FrameIo> {
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).recv(buf).await
    }
    async fn recv_to(&self, buf: &mut [u8]) -> std::io::Result<(usize, Option<Mac>)> {
        (**self).recv_to(buf).await
    }
    async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        (**self).send(buf).await
    }
}

#[cfg(feature = "tokio")]
#[cfg_attr(feature = "std", async_trait::async_trait)]
impl FrameIo for tokio::net::UnixDatagram {
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::net::UnixDatagram::recv(self, buf).await
    }
    async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        tokio::net::UnixDatagram::send(self, buf).await
    }
}

#[cfg(feature = "tokio")]
#[cfg_attr(feature = "std", async_trait::async_trait)]
impl FrameIo for tokio::net::UdpSocket {
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::net::UdpSocket::recv(self, buf).await
    }
    async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        tokio::net::UdpSocket::send(self, buf).await
    }
}

/// Point-to-point [`LinkT`] adapter over any [`FrameIo`] byte pipe.
///
/// The carrier has exactly one peer, so the destination MAC is irrelevant to
/// delivery: every frame goes to the one peer.  This adapter just frames
/// `[dst][src][protocol][payload]` onto the pipe and parses it back, and so
/// inherits the default [`LinkT::send_all`] (a loop over [`send`](LinkT::send))
/// — there is no fan-out to exploit on a single peer.
///
/// [`send`]: LinkT::send
pub struct Link<Io: FrameIo> {
    socket: Io,
    buffer: [u8; MAX_LINK_FRAME_LEN],
}

impl<Io: FrameIo> Link<Io> {
    /// Wrap any message-oriented async byte pipe as a point-to-point mesh
    /// interface.
    pub fn new(socket: Io) -> Self {
        Self {
            socket,
            buffer: [0u8; MAX_LINK_FRAME_LEN],
        }
    }
}

impl<Io: FrameIo> LinkT for Link<Io> {
    /// An IP or Ethernet carrier: megabits, unless config says otherwise.
    fn speed(&self) -> wayfinder::link::LinkSpeed {
        wayfinder::link::LinkSpeed::Fast
    }

    async fn send(&mut self, origin: Mac, data: &LinkFrameData<'_>) -> Result<usize, LinkError> {
        // A point-to-point pipe has no wire-vs-mesh protocol split, so the
        // EtherType-shaped field written is `data.protocol` itself.
        let Some(idx) = frame_into_buf(origin, data.protocol, data, &mut self.buffer) else {
            tracing::trace!(
                payload_len = data.payload.len(),
                "drop: frame exceeds link buffer"
            );
            return Ok(0);
        };
        self.socket
            .send(&self.buffer[..idx])
            .await
            .map_err(|e| send_error(&e))?;
        Ok(idx)
    }

    async fn recv(&mut self) -> Result<Received<'_>, LinkError> {
        // The socket is message-oriented (a datagram per frame), so a single
        // recv yields exactly one whole frame — no buffering or reassembly.
        let n = self.socket.recv(&mut self.buffer).await.map_err(|e| {
            tracing::warn!(error = ?e, "link recv failed");
            LinkError::Io
        })?;
        // A peer's bytes that are not a frame: its fault, not the socket's.
        let frame =
            LinkFrame::ref_from_bytes(&self.buffer[..n]).map_err(|_| LinkError::MalformedFrame)?;
        // A bare byte pipe carries no signal information.
        Ok(Received {
            frame,
            metrics: LinkMetrics::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full queue is this node having too much to send, and must not be
    /// reported as a broken link.
    #[test]
    fn a_full_socket_queue_is_a_busy_link() {
        let error = |code| send_error(&std::io::Error::from_raw_os_error(code));
        assert!(matches!(error(libc::ENOBUFS), LinkError::MediumBusy));
        assert!(matches!(error(libc::EAGAIN), LinkError::MediumBusy));
        assert!(matches!(error(libc::ENETUNREACH), LinkError::Io));
    }
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::Mutex;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// In-memory [`FrameIo`]: `recv` drains a preloaded inbound queue (and
    /// parks forever once empty, so `now_or_never` reports "nothing pending"),
    /// while `send` records every datagram into a shared buffer.  `sent` is an
    /// `Arc` so a test can keep a handle to inspect outbound frames after the
    /// `FakeIo` has been moved into a `Link`.
    #[derive(Default, Clone)]
    struct FakeIo {
        inbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    #[cfg_attr(feature = "std", async_trait::async_trait)]
    impl FrameIo for FakeIo {
        async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            loop {
                if let Some(frame) = self.inbound.lock().unwrap().pop_front() {
                    buf[..frame.len()].copy_from_slice(&frame);
                    return Ok(frame.len());
                }
                // Nothing queued: park so `now_or_never` resolves to `None`.
                std::future::pending::<()>().await;
            }
        }
        async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }
    }

    /// The blanket [`Link`] adapter frames a [`LinkFrameData`] onto the pipe so
    /// it parses back as the same `[dst][src][protocol][payload]` frame.
    #[tokio::test]
    async fn link_send_round_trips_a_frame() {
        let io = FakeIo::default();
        let sent = io.sent.clone();
        let mut link = Link::new(io);

        let payload = [0xde, 0xad, 0xbe, 0xef];
        link.send(
            mac(1),
            &LinkFrameData {
                dst: mac(2),
                protocol: 0x4305,
                payload: &payload,
            },
        )
        .await
        .unwrap();

        let datagrams = sent.lock().unwrap();
        assert_eq!(datagrams.len(), 1);
        let frame = LinkFrame::ref_from_bytes(&datagrams[0]).unwrap();
        assert_eq!(frame.src, mac(1));
        assert_eq!(frame.dst, mac(2));
        assert_eq!(frame.protocol.get(), 0x4305);
        assert_eq!(&frame.payload, &payload);
    }

    /// `recv` on the blanket adapter yields the parsed frame and — because a
    /// bare byte pipe carries no signal information — default metrics.
    #[tokio::test]
    async fn link_recv_yields_frame_with_default_metrics() {
        let io = FakeIo::default();
        // Preload one frame: src=3, dst=4, proto=0x4305, payload=[1,2,3].
        // Ethernet-shaped layout: [dst][src][protocol big-endian][payload].
        let mut raw = Vec::new();
        raw.extend_from_slice(mac(4).as_bytes());
        raw.extend_from_slice(mac(3).as_bytes());
        raw.extend_from_slice(&0x4305u16.to_be_bytes());
        raw.extend_from_slice(&[1, 2, 3]);
        io.inbound.lock().unwrap().push_back(raw);

        let mut link = Link::new(io);
        let received = link.recv().await.unwrap();
        assert_eq!(received.frame.src, mac(3));
        assert_eq!(received.frame.dst, mac(4));
        assert_eq!(&received.frame.payload, &[1, 2, 3]);
        assert_eq!(received.metrics, LinkMetrics::default());
    }

    /// The default `send_all` fans a single payload out to each destination by
    /// looping `send` — one datagram per destination, in order.
    #[tokio::test]
    async fn default_send_all_loops_send_per_destination() {
        let io = FakeIo::default();
        let sent = io.sent.clone();
        let mut link = Link::new(io);

        let dsts = [mac(10), mac(11), mac(12)];
        link.send_all(mac(1), &dsts, 0x4305, &[0x42]).await.unwrap();

        let datagrams = sent.lock().unwrap();
        assert_eq!(datagrams.len(), 3);
        for (datagram, expected_dst) in datagrams.iter().zip(dsts) {
            let frame = LinkFrame::ref_from_bytes(datagram).unwrap();
            assert_eq!(frame.dst, expected_dst);
            assert_eq!(&frame.payload, &[0x42]);
        }
    }

    /// A `LinkT` with a native bulk path, proving an implementer can override
    /// `send_all` to send once instead of N times.
    #[derive(Default)]
    struct BulkLink {
        /// Number of times the bulk `send_all` path ran.
        bulk_calls: usize,
        /// Number of individual `send` calls.
        unit_sends: usize,
        /// Metrics to report from the next `recv`.
        next_metrics: LinkMetrics,
        last_frame: Vec<u8>,
    }

    impl LinkT for BulkLink {
        async fn send(
            &mut self,
            _origin: Mac,
            _data: &LinkFrameData<'_>,
        ) -> Result<usize, LinkError> {
            self.unit_sends += 1;
            Ok(0)
        }

        async fn send_all(
            &mut self,
            _origin: Mac,
            _dsts: &[Mac],
            _protocol: u16,
            _payload: &[u8],
        ) -> Result<(), LinkError> {
            // One medium operation regardless of how many destinations.
            self.bulk_calls += 1;
            Ok(())
        }

        async fn recv(&mut self) -> Result<Received<'_>, LinkError> {
            self.last_frame = {
                // Ethernet-shaped: [dst][src][protocol big-endian].
                let mut raw = Vec::new();
                raw.extend_from_slice(mac(8).as_bytes());
                raw.extend_from_slice(mac(7).as_bytes());
                raw.extend_from_slice(&0x4305u16.to_be_bytes());
                raw
            };
            let frame = LinkFrame::ref_from_bytes(&self.last_frame).map_err(|_| LinkError::Io)?;
            Ok(Received {
                frame,
                metrics: self.next_metrics,
            })
        }
    }

    /// An overriding implementer takes its single bulk path and never falls
    /// back to per-destination `send`.
    #[tokio::test]
    async fn overridden_send_all_uses_bulk_path() {
        let mut link = BulkLink::default();
        link.send_all(mac(1), &[mac(2), mac(3), mac(4)], 0x4305, &[0])
            .await
            .unwrap();
        assert_eq!(link.bulk_calls, 1);
        assert_eq!(link.unit_sends, 0);
    }

    /// A radio-style link surfaces its per-frame physical metrics through
    /// `recv`, so the driver can fold them into the engine.
    #[tokio::test]
    async fn recv_surfaces_link_metrics() {
        let mut link = BulkLink {
            next_metrics: LinkMetrics {
                rssi_dbm: Some(-72),
                snr_db: Some(9),
                quality: Some(200),
            },
            ..Default::default()
        };
        let received = link.recv().await.unwrap();
        assert_eq!(received.metrics.rssi_dbm, Some(-72));
        assert_eq!(received.metrics.snr_db, Some(9));
        assert_eq!(received.metrics.quality, Some(200));
    }
    /// `NullEgress` is the local device of a node that bridges nothing — a
    /// certificate authority with no TAP and no NIC to attach. Its `send` must
    /// accept and discard, reporting the whole frame written: a short write
    /// would look to the driver like a partially-delivered frame.
    #[tokio::test]
    async fn null_egress_discards_sent_frames() {
        let io = NullEgress;
        assert_eq!(io.send(&[1, 2, 3, 4]).await.unwrap(), 4);
        assert_eq!(io.send(&[]).await.unwrap(), 0);
    }

    /// And its `recv` must park forever rather than resolve — in particular
    /// never `Ok(0)`, which the driver's local-device arm would read as a
    /// readable-but-empty device and spin on. `now_or_never` yielding `None`
    /// is what "parks" means here.
    #[tokio::test]
    async fn null_egress_never_receives() {
        use futures::FutureExt;

        let io = NullEgress;
        let mut buf = [0u8; 64];
        assert!(io.recv(&mut buf).now_or_never().is_none());
    }
}
