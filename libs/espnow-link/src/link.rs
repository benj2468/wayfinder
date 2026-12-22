//! [`EspNowLink`]: the `LinkT`, over whatever implements [`EspNowRadio`].

use interfaces::frame::LinkFrameData;
use interfaces::frame::Mac;
use interfaces::link::LinkError;
use interfaces::link::LinkMetrics;
use tracing::debug;
use tracing::error;
use tracing::trace;
use wayfinder::link::FanOut;
use wayfinder::link::LinkSpeed;
use wayfinder::link::LinkT;
use wayfinder::link::Received;

use crate::MAX_FRAME_LEN;
use crate::MAX_PACKET_LEN;
use crate::packet;
use crate::packet::DropReason;
use crate::packet::TAG_LEN;
use crate::packet::decode_packet;
use crate::packet::encode_packet;
use crate::peers::PeerTable;

/// After this many unicasts in a row without an acknowledgement, a peer is
/// sent broadcasts until it is heard from again.
///
/// The radio retries a unicast to a dead neighbor for up to ~100 ms (design 38
/// §4.4) with the whole router loop waiting, so an unbounded run of them
/// stalls the node for as long as routing keeps choosing that hop.
pub const DEMOTE_AFTER: u8 = 3;

/// One received ESP-NOW payload's metadata; the bytes are in the buffer
/// [`EspNowRadio::recv`] was given.
#[derive(Clone, Copy, Debug)]
pub struct RadioRx {
    /// The sender's radio address.
    pub src: [u8; 6],
    /// The payload's length on the air. More than the buffer holds means it
    /// did not fit, and the link drops it.
    pub len: usize,
    /// Received signal strength, in dBm.
    pub rssi_dbm: i32,
}

/// How a transmission failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioTxError {
    /// It went out, and the peer never acknowledged it. Unicast only.
    NoAck,
    /// The radio took the frame and never reported what became of it. Final:
    /// the radio is not used again until the board resets, because a late
    /// report would be read as the next send's.
    Wedged,
    /// The radio refused the frame, for example with its transmit buffers full.
    Other,
}

/// The radio did not register a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerError;

/// The board's allocator, which the Wi-Fi driver shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapUse {
    /// Bytes free now.
    pub free: usize,
    /// The most bytes ever in use at once.
    pub max_used: usize,
}

/// The ESP-NOW radio, as this crate needs it. A board implements it over
/// Espressif's driver.
// `Send` is on the implementor, as `LinkT` requires; the futures need not be.
#[allow(async_fn_in_trait)]
pub trait EspNowRadio: Send {
    /// Transmit `bytes` to `dst`, which is a peer [`add_peer`](Self::add_peer)
    /// accepted, or broadcast. Resolves once the radio reports the outcome.
    ///
    /// Must itself bound that wait, with [`RadioTxError::Wedged`]. Not
    /// cancel-safe, and the driver never cancels it.
    async fn send(&mut self, dst: [u8; 6], bytes: &[u8]) -> Result<(), RadioTxError>;

    /// The next received payload, its first `buf.len()` bytes copied into
    /// `buf`.
    ///
    /// Must be cancel-safe: the driver drops it at every timer tick, and a
    /// payload taken off the radio's queue by a dropped call is lost.
    async fn recv(&mut self, buf: &mut [u8; MAX_PACKET_LEN]) -> RadioRx;

    /// Register `mac`, so that unicast to it is accepted.
    fn add_peer(&mut self, mac: [u8; 6]) -> Result<(), PeerError>;

    /// Unregister `mac`.
    fn remove_peer(&mut self, mac: [u8; 6]);

    /// The heap's state, for the counter line. `None` where there is none to
    /// report.
    fn heap(&self) -> Option<HeapUse> {
        None
    }
}

/// What the link has seen go wrong since it came up.
///
/// Logged at `debug!` with a broadcast send whenever one has changed, so at
/// the OGM cadence at most, however fast a stranger transmits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Unicasts no peer acknowledged.
    pub unicast_unacked: u32,
    /// Unicasts sent as broadcasts because the radio would not register the
    /// peer.
    pub peer_fallback_broadcast: u32,
    /// Times a peer reached [`DEMOTE_AFTER`].
    pub peer_demoted: u32,
    /// Payloads from some other ESP-NOW user, or in a version this build does
    /// not speak.
    pub rx_foreign: u32,
    /// Payloads tagged as ours that did not hold a usable frame.
    pub rx_malformed: u32,
}

/// A mesh interface over ESP-NOW.
///
/// Needs the station's radio address to be the node's mesh [`Mac`]: that is
/// what lets a next hop's `Mac` be used as the address to transmit to.
pub struct EspNowLink<R: EspNowRadio> {
    radio: R,
    peers: PeerTable,
    counters: Counters,
    /// `counters` as last logged.
    logged: Counters,
    /// The radio lost a send ([`RadioTxError::Wedged`]) and is not used again.
    retired: bool,
    /// The packet being sent, or the one [`Received::frame`] borrows. One
    /// buffer serves both, since `&mut self` keeps them from overlapping.
    buf: [u8; MAX_PACKET_LEN],
}

impl<R: EspNowRadio> EspNowLink<R> {
    /// A link over `radio`, which must already be on the mesh's channel.
    pub fn new(radio: R) -> Self {
        Self {
            radio,
            peers: PeerTable::default(),
            counters: Counters::default(),
            logged: Counters::default(),
            retired: false,
            buf: [0; MAX_PACKET_LEN],
        }
    }

    /// The link's counters.
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Broadcast one full-length packet that every receiver drops as an
    /// unknown version, logging the length that arrived.
    ///
    /// Sent once at bring-up. It is how a board run shows that the radio
    /// carries more than ESP-NOW v1's 250 bytes, which this format relies on.
    pub async fn send_probe(&mut self) -> Result<(), LinkError> {
        if self.retired {
            return Err(LinkError::NotPresent);
        }
        packet::probe(&mut self.buf);
        match self.radio.send(Mac::BROADCAST.0, &self.buf).await {
            Ok(()) | Err(RadioTxError::NoAck) => Ok(()),
            Err(e) => Err(self.failed(e)),
        }
    }

    /// Whether `dst` can be sent a unicast now, registering it with the radio
    /// on first use.
    fn unicast_to(&mut self, dst: Mac) -> bool {
        // A group address is nobody's radio address.
        if dst.is_multicast() {
            return false;
        }
        if let Some(no_acks) = self.peers.touch(dst) {
            return no_acks < DEMOTE_AFTER;
        }
        if let Some(evicted) = self.peers.evict_if_full() {
            self.radio.remove_peer(evicted.0);
        }
        if self.radio.add_peer(dst.0).is_err() {
            self.counters.peer_fallback_broadcast =
                self.counters.peer_fallback_broadcast.wrapping_add(1);
            trace!(?dst, "tx: peer not registered, sending as a broadcast");
            return false;
        }
        self.peers.insert(dst);
        true
    }

    /// Account for a send the radio did not make, retiring the link if the
    /// radio is lost.
    fn failed(&mut self, error: RadioTxError) -> LinkError {
        if error != RadioTxError::Wedged {
            return LinkError::TransmitFailed;
        }
        self.retired = true;
        error!("espnow: send callback never fired, link retired until reset");
        LinkError::NotPresent
    }

    /// Log the counters if any has changed since they last were.
    fn log_counters(&mut self) {
        if self.counters == self.logged {
            return;
        }
        self.logged = self.counters;
        let Counters {
            unicast_unacked,
            peer_fallback_broadcast,
            peer_demoted,
            rx_foreign,
            rx_malformed,
        } = self.counters;
        let heap = self.radio.heap();
        debug!(
            unicast_unacked,
            peer_fallback_broadcast,
            peer_demoted,
            rx_foreign,
            rx_malformed,
            heap_free = heap.map(|h| h.free),
            heap_max_used = heap.map(|h| h.max_used),
            "espnow counters"
        );
    }
}

impl<R: EspNowRadio> LinkT for EspNowLink<R> {
    fn fan_out(&self) -> Option<FanOut> {
        Some(FanOut::broadcast(MAX_FRAME_LEN))
    }

    /// ESP-NOW sends at 1 Mbit/s unless a peer is given another rate, and this
    /// link gives none: faster than LoRa, slower than Wi-Fi proper.
    fn speed(&self) -> LinkSpeed {
        LinkSpeed::Medium
    }

    /// Unicast to a neighbor that acknowledges, and a broadcast otherwise:
    /// receivers take either, since the router filters on the frame's own
    /// `dst`.
    ///
    /// A unicast nobody acknowledged is still `Ok`. It was transmitted, so it
    /// is airtime `record_tx` should see, and recovering the frame is
    /// routing's job.
    async fn send(&mut self, origin: Mac, data: &LinkFrameData<'_>) -> Result<usize, LinkError> {
        if self.retired {
            return Err(LinkError::NotPresent);
        }
        let len = encode_packet(origin, data, &mut self.buf)?;
        let dst = data.dst;
        if dst.is_broadcast() {
            self.log_counters();
        }

        let unicast = self.unicast_to(dst);
        let radio_dst = if unicast { dst } else { Mac::BROADCAST };
        match self.radio.send(radio_dst.0, &self.buf[..len]).await {
            Ok(()) if unicast => self.peers.alive(dst),
            Err(RadioTxError::NoAck) if unicast => {
                trace!(?dst, "tx: unicast unacknowledged");
                self.counters.unicast_unacked = self.counters.unicast_unacked.wrapping_add(1);
                if self.peers.no_ack(dst) == DEMOTE_AFTER {
                    self.counters.peer_demoted = self.counters.peer_demoted.wrapping_add(1);
                }
            }
            // A broadcast has nobody to acknowledge it.
            Ok(()) | Err(RadioTxError::NoAck) => {}
            Err(e) => return Err(self.failed(e)),
        }
        Ok(len - TAG_LEN)
    }

    /// Cancel-safe: the radio's `recv` is the only await, and nothing is kept
    /// across it.
    async fn recv<'a>(&'a mut self) -> Result<Received<'a>, LinkError> {
        if self.retired {
            return core::future::pending().await;
        }
        let rx = loop {
            let rx = self.radio.recv(&mut self.buf).await;
            // One that did not fit the buffer was cut short, and a truncated
            // frame parses and lies.
            let reason = match decode_packet(rx.src, &self.buf[..rx.len.min(MAX_PACKET_LEN)]) {
                Ok(_) if rx.len <= MAX_PACKET_LEN => break rx,
                Ok(_) => DropReason::Malformed,
                Err(reason) => reason,
            };
            let counter = match reason {
                DropReason::Foreign | DropReason::UnknownVersion(_) => {
                    &mut self.counters.rx_foreign
                }
                DropReason::Malformed | DropReason::SrcMismatch => &mut self.counters.rx_malformed,
            };
            *counter = counter.wrapping_add(1);
            trace!(src = ?Mac(rx.src), len = rx.len, ?reason, "drop: not a mesh frame");
        };
        self.peers.alive(Mac(rx.src));

        // Again, outside the loop: the borrow it returns cannot escape a loop
        // that goes on writing to `buf`.
        let frame =
            decode_packet(rx.src, &self.buf[..rx.len]).map_err(|_| LinkError::MalformedFrame)?;
        let rssi = rx.rssi_dbm.clamp(i16::MIN.into(), i16::MAX.into()) as i16;
        Ok(Received {
            frame,
            metrics: LinkMetrics {
                rssi_dbm: Some(rssi),
                ..LinkMetrics::default()
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use core::pin::pin;
    use core::task::Poll;
    use std::collections::VecDeque;

    use embassy_futures::block_on;
    use embassy_futures::poll_once;

    use super::*;
    use crate::PEERS;

    const BROADCAST: [u8; 6] = [0xff; 6];

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// A radio that records what it is asked and answers from a script. Like
    /// the real one, it refuses a unicast to a peer it was not given.
    #[derive(Default)]
    struct FakeRadio {
        sent: Vec<([u8; 6], Vec<u8>)>,
        /// Outcomes for unicasts, in order; `Ok` once it runs out.
        unicast: VecDeque<Result<(), RadioTxError>>,
        broadcast: Option<RadioTxError>,
        rx: VecDeque<([u8; 6], Vec<u8>, i32)>,
        registered: Vec<[u8; 6]>,
        refuse_peers: bool,
    }

    impl EspNowRadio for FakeRadio {
        async fn send(&mut self, dst: [u8; 6], bytes: &[u8]) -> Result<(), RadioTxError> {
            self.sent.push((dst, bytes.to_vec()));
            if dst == BROADCAST {
                return self.broadcast.map_or(Ok(()), Err);
            }
            assert!(self.registered.contains(&dst), "unicast to a non-peer");
            self.unicast.pop_front().unwrap_or(Ok(()))
        }

        async fn recv(&mut self, buf: &mut [u8; MAX_PACKET_LEN]) -> RadioRx {
            let Some((src, bytes, rssi_dbm)) = self.rx.pop_front() else {
                return core::future::pending().await;
            };
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            RadioRx {
                src,
                len: bytes.len(),
                rssi_dbm,
            }
        }

        fn add_peer(&mut self, mac: [u8; 6]) -> Result<(), PeerError> {
            if self.refuse_peers {
                return Err(PeerError);
            }
            assert!(!self.registered.contains(&mac), "registered twice");
            assert!(self.registered.len() < PEERS, "over the radio's limit");
            self.registered.push(mac);
            Ok(())
        }

        fn remove_peer(&mut self, mac: [u8; 6]) {
            self.registered.retain(|m| *m != mac);
        }
    }

    type Link = EspNowLink<FakeRadio>;

    /// Send `payload` to `dst` as `mac(1)`.
    fn send(link: &mut Link, dst: Mac, payload: &[u8]) -> Result<usize, LinkError> {
        let data = LinkFrameData {
            dst,
            protocol: 0x4305,
            payload,
        };
        let result = block_on(link.send(mac(1), &data));
        link.peers.assert_invariants();
        let mut table: Vec<[u8; 6]> = link.peers.macs().iter().map(|m| m.0).collect();
        let mut radio = link.radio.registered.clone();
        table.sort();
        radio.sort();
        assert_eq!(table, radio, "the table and the radio disagree");
        result
    }

    /// The radio address the last packet went to.
    fn last_dst(link: &Link) -> [u8; 6] {
        link.radio.sent.last().unwrap().0
    }

    fn packet(from: Mac, payload: &[u8]) -> Vec<u8> {
        let mut out = [0u8; MAX_PACKET_LEN];
        let data = LinkFrameData {
            dst: mac(1),
            protocol: 0x4305,
            payload,
        };
        let n = encode_packet(from, &data, &mut out).unwrap();
        out[..n].to_vec()
    }

    /// Queue a good frame from `from` and receive it.
    fn hear(link: &mut Link, from: Mac) {
        link.radio.rx.push_back((from.0, packet(from, b"x"), -40));
        let Poll::Ready(received) = poll_once(pin!(link.recv())) else {
            panic!("a queued frame was not received");
        };
        assert_eq!(received.unwrap().frame.src, from);
    }

    fn unanswered(n: usize) -> FakeRadio {
        FakeRadio {
            unicast: std::iter::repeat_n(Err(RadioTxError::NoAck), n).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn one_links_send_is_anothers_recv() {
        let mut a = Link::new(FakeRadio::default());
        let sent = send(&mut a, mac(2), b"hello").unwrap();
        let (dst, bytes) = a.radio.sent.pop().unwrap();
        assert_eq!(dst, mac(2).0);
        assert_eq!(sent, wayfinder_link_utils::LINK_HEADER_LEN + 5);

        let mut b = Link::new(FakeRadio::default());
        b.radio.rx.push_back((mac(1).0, bytes, -61));
        let received = block_on(b.recv()).unwrap();
        assert_eq!(received.frame.src, mac(1));
        assert_eq!(received.frame.dst, mac(2));
        assert_eq!(&received.frame.payload, b"hello");
        assert_eq!(received.metrics.rssi_dbm, Some(-61));
        // Left for the engine to derive; no LQI is invented.
        assert_eq!(received.metrics.quality, None);
    }

    #[test]
    fn an_rssi_no_i16_holds_is_clamped() {
        let mut link = Link::new(FakeRadio::default());
        link.radio
            .rx
            .push_back((mac(2).0, packet(mac(2), b"x"), i32::MIN));
        let received = block_on(link.recv()).unwrap();
        assert_eq!(received.metrics.rssi_dbm, Some(i16::MIN));
    }

    #[test]
    fn a_broadcast_registers_no_peer() {
        let mut link = Link::new(FakeRadio::default());
        send(&mut link, Mac::BROADCAST, b"ogm").unwrap();
        assert_eq!(last_dst(&link), BROADCAST);
        assert!(link.radio.registered.is_empty());
    }

    /// A group address is nobody's radio address, so it cannot be a peer.
    #[test]
    fn a_multicast_destination_goes_out_as_a_broadcast() {
        let mut link = Link::new(FakeRadio::default());
        send(&mut link, Mac([0x01, 0, 0x5e, 1, 2, 3]), b"group").unwrap();
        assert_eq!(last_dst(&link), BROADCAST);
        assert!(link.radio.registered.is_empty());
    }

    #[test]
    fn a_unicast_registers_its_peer_once_and_evicts_the_oldest() {
        let mut link = Link::new(FakeRadio::default());
        for n in 0..PEERS as u8 {
            send(&mut link, mac(10 + n), b"x").unwrap();
            send(&mut link, mac(10 + n), b"x").unwrap();
        }
        send(&mut link, mac(10), b"x").unwrap(); // 11 is now the oldest
        send(&mut link, mac(99), b"x").unwrap();
        assert_eq!(last_dst(&link), mac(99).0);
        assert!(link.radio.registered.contains(&mac(10).0));
        assert!(!link.radio.registered.contains(&mac(11).0));
    }

    #[test]
    fn a_refused_peer_is_sent_a_broadcast() {
        let mut link = Link::new(FakeRadio {
            refuse_peers: true,
            ..Default::default()
        });
        send(&mut link, mac(2), b"x").unwrap();
        assert_eq!(last_dst(&link), BROADCAST);
        assert_eq!(link.counters().peer_fallback_broadcast, 1);
        assert_eq!(link.radio.sent.len(), 1);
    }

    /// It was transmitted, so it is airtime and counts as sent. Recovering the
    /// frame is routing's job.
    #[test]
    fn an_unacknowledged_unicast_is_ok_and_counted() {
        let mut link = Link::new(unanswered(1));
        assert!(send(&mut link, mac(2), b"x").is_ok());
        assert_eq!(link.counters().unicast_unacked, 1);
        assert_eq!(link.counters().peer_demoted, 0);
    }

    #[test]
    fn a_silent_peer_is_demoted_until_heard_from() {
        let limit = usize::from(DEMOTE_AFTER);
        let mut link = Link::new(unanswered(2 * limit));
        for round in 1..=2 {
            for _ in 0..limit {
                send(&mut link, mac(2), b"x").unwrap();
                assert_eq!(last_dst(&link), mac(2).0);
            }
            assert_eq!(link.counters().peer_demoted, round);
            for _ in 0..5 {
                send(&mut link, mac(2), b"x").unwrap();
                assert_eq!(last_dst(&link), BROADCAST);
            }
            assert_eq!(link.counters().unicast_unacked, round * limit as u32);
            // Another peer being heard from says nothing about this one.
            hear(&mut link, mac(3));
            send(&mut link, mac(2), b"x").unwrap();
            assert_eq!(last_dst(&link), BROADCAST);
            hear(&mut link, mac(2));
        }
        send(&mut link, mac(2), b"x").unwrap();
        assert_eq!(last_dst(&link), mac(2).0);
        assert_eq!(link.counters().peer_demoted, 2);
    }

    #[test]
    fn an_acknowledgement_restarts_the_run() {
        let mut link = Link::new(FakeRadio::default());
        let no_ack = Err(RadioTxError::NoAck);
        link.radio.unicast = [no_ack, no_ack, Ok(()), no_ack, no_ack].into();
        for _ in 0..5 {
            send(&mut link, mac(2), b"x").unwrap();
        }
        assert_eq!(link.counters().unicast_unacked, 4);
        assert_eq!(link.counters().peer_demoted, 0);
    }

    #[test]
    fn a_refused_transmission_is_a_busy_medium() {
        let mut link = Link::new(FakeRadio::default());
        link.radio.unicast = [Err(RadioTxError::Other)].into();
        assert!(matches!(
            send(&mut link, mac(2), b"x"),
            Err(LinkError::TransmitFailed)
        ));
        assert_eq!(link.counters(), Counters::default());
    }

    #[test]
    fn an_oversized_frame_reaches_neither_the_radio_nor_the_table() {
        let mut link = Link::new(FakeRadio::default());
        assert!(matches!(
            send(&mut link, mac(2), &[0; MAX_FRAME_LEN]),
            Err(LinkError::BufferFull)
        ));
        assert!(link.radio.sent.is_empty());
        assert!(link.radio.registered.is_empty());
    }

    /// A late report would be taken for the next send's, so there is none.
    #[test]
    fn a_wedged_radio_is_never_used_again() {
        let mut link = Link::new(FakeRadio {
            broadcast: Some(RadioTxError::Wedged),
            ..Default::default()
        });
        link.radio
            .rx
            .push_back((mac(2).0, packet(mac(2), b"x"), -40));
        for dst in [Mac::BROADCAST, Mac::BROADCAST, mac(2)] {
            assert!(matches!(
                send(&mut link, dst, b"x"),
                Err(LinkError::NotPresent)
            ));
        }
        assert!(matches!(
            block_on(link.send_probe()),
            Err(LinkError::NotPresent)
        ));
        assert_eq!(link.radio.sent.len(), 1);
        assert!(poll_once(pin!(link.recv())).is_pending());
    }

    /// Junk is counted and skipped; the frame behind it still arrives, in the
    /// same call.
    #[test]
    fn recv_skips_what_is_not_a_mesh_frame() {
        let mut link = Link::new(FakeRadio::default());
        let mut other_version = packet(mac(2), b"x");
        other_version[1] = 9;
        let mut too_long = packet(mac(2), b"x");
        too_long.resize(1470, 0);
        for bytes in [
            b"doorbell".to_vec(),
            other_version,
            packet(mac(2), b"x")[..5].to_vec(),
            too_long,
            packet(mac(3), b"src mismatch"),
        ] {
            link.radio.rx.push_back((mac(2).0, bytes, -40));
        }
        hear(&mut link, mac(2));
        assert_eq!(link.counters().rx_foreign, 2);
        assert_eq!(link.counters().rx_malformed, 3);
    }

    /// Only a frame that parses is evidence about the peer.
    #[test]
    fn junk_from_a_demoted_peers_address_does_not_restore_it() {
        let mut link = Link::new(unanswered(usize::from(DEMOTE_AFTER)));
        for _ in 0..DEMOTE_AFTER {
            send(&mut link, mac(2), b"x").unwrap();
        }
        link.radio.rx.push_back((mac(2).0, b"junk".to_vec(), -40));
        assert!(poll_once(pin!(link.recv())).is_pending());
        send(&mut link, mac(2), b"x").unwrap();
        assert_eq!(last_dst(&link), BROADCAST);
    }

    #[test]
    fn the_probe_is_a_full_length_broadcast() {
        let mut link = Link::new(FakeRadio::default());
        block_on(link.send_probe()).unwrap();
        let (dst, bytes) = &link.radio.sent[0];
        assert_eq!(*dst, BROADCAST);
        assert_eq!(bytes.len(), MAX_PACKET_LEN);
    }

    /// The counter line is due on a broadcast after a change, and only then,
    /// so received junk cannot set its rate.
    #[test]
    fn counters_are_logged_only_on_a_broadcast_after_a_change() {
        let mut link = Link::new(FakeRadio::default());
        for _ in 0..3 {
            link.radio.rx.push_back((mac(2).0, b"junk".to_vec(), -40));
        }
        assert!(poll_once(pin!(link.recv())).is_pending());
        assert_ne!(link.logged, link.counters, "receiving logs nothing");
        send(&mut link, mac(2), b"x").unwrap();
        assert_ne!(link.logged, link.counters, "nor does a unicast");
        send(&mut link, Mac::BROADCAST, b"x").unwrap();
        assert_eq!(link.logged, link.counters);
    }
}
