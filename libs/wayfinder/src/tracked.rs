//! Tracking a node's traffic end to end (design 46): the packets, and what they
//! tell the two ledgers in [`delivery`](crate::delivery).
//!
//! The ledgers trust what they are given, so this is where that trust is
//! earned. On an authenticated mesh a packet reaches a ledger only once its
//! end-to-end tag verified, and one of the untagged types never does: a relay
//! could have stripped the tag. On an open mesh nothing can be verified, and
//! only the untagged types are used.
//!
//! A router whose profile names no capacity for a ledger does none of this. The
//! `== 0` checks are on constants, so a relay's image does not even carry the
//! code.

use super::*;
use crate::auth::EndToEndVerdict;
use crate::delivery::EpochAlreadySet;
use crate::delivery::FirstHopDelivery;
use crate::delivery::HopAlarm;
use crate::delivery::Report;
use crate::delivery::ReportRefused;
use crate::delivery::SourceReceipts;
use crate::delivery::Stamp;
use crate::delivery::Uncounted;
use batman::wire::BatmanDeliveryReportOpenPacket;
use batman::wire::BatmanDeliveryReportPacket;
use batman::wire::BatmanUnicastTrackedOpenPacket;
use batman::wire::BatmanUnicastTrackedPacket;
use wayfinder_alarm::AlarmKind;
use wayfinder_alarm::NodeId;
use wayfinder_alarm::Severity;
use wayfinder_alarm::Subject;

/// The hop limit a locally originated packet starts with.
const TTL: u8 = 50;

/// What the ledgers do not show: received packets that changed neither, and
/// data this node sent without tracking it, by reason. Each count stops at its
/// maximum.
///
/// Received data counted here still reached the host. Its source just never hears so,
/// and judges it lost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryCounters {
    /// Data that cannot be shown to come from the source it names: a wrong tag,
    /// no tag on an authenticated mesh, or an impossible source address.
    pub data_unverified: u32,
    /// Data whose source this node holds no live key for.
    pub data_no_key: u32,
    /// Data from an earlier boot of its source than the one being counted.
    pub data_older_epoch: u32,
    /// Data from a new source while every row was busy.
    pub data_no_free_row: u32,
    /// Reports that cannot be shown to come from the node they name.
    pub reports_unverified: u32,
    /// Reports from a node this one holds no live key for.
    pub reports_no_key: u32,
    /// Reports about another boot of this node.
    pub reports_wrong_epoch: u32,
    /// Reports that claim a frame this node has not sent.
    pub reports_ahead: u32,
    /// Reports from a node whose traffic is not being tracked.
    pub reports_no_row: u32,
    /// Reports this node owed and could not send, for want of a route, a key or
    /// room in the buffer.
    pub reports_unsent: u32,
    /// Data this node numbered and then could not send: over its own link's
    /// frame size, or with no key for the next hop.
    pub data_unsent: u32,
    /// Data this node sent untracked, because
    /// [`track_data`](crate::features::LinkFeatures::track_data) is off on the
    /// link it left on.
    pub data_sent_untracked: u32,
}

/// Count one drop, with its reason in the trace.
fn note(counter: &mut u32, reason: &'static str) {
    trace_drop(reason);
    *counter = counter.saturating_add(1);
}

impl<
    const ORIGINATORS: usize,
    const INTERFACES: usize,
    const MCAST_MEMBERS: usize,
    const LOCAL_MCAST: usize,
    const IDENT_TABLE: usize,
    const IDENT_LIVE: usize,
    const LINK_QUALITY: usize,
    const NEIGHBOR_KEYS: usize,
    const REVOKED: usize,
    const IN_FLIGHT_CERT_REQUESTS: usize,
    const PENDING_REPLIES: usize,
    const TRACKED_DESTS: usize,
    const REPORTING_SOURCES: usize,
>
    CentralRouter<
        ORIGINATORS,
        INTERFACES,
        MCAST_MEMBERS,
        LOCAL_MCAST,
        IDENT_TABLE,
        IDENT_LIVE,
        LINK_QUALITY,
        NEIGHBOR_KEYS,
        REVOKED,
        IN_FLIGHT_CERT_REQUESTS,
        PENDING_REPLIES,
        TRACKED_DESTS,
        REPORTING_SOURCES,
    >
{
    /// Give this boot its epoch. From then on this node tracks the unicast
    /// traffic it originates onto every link with
    /// [`track_data`](crate::features::LinkFeatures::track_data) on.
    ///
    /// `epoch` must be above every epoch this node's identity has used before,
    /// and already be stored durably. A reused one lets recorded data and
    /// reports be replayed.
    ///
    /// # Errors
    ///
    /// [`EpochAlreadySet`] on a second call, which changes nothing.
    pub fn set_boot_epoch(&mut self, epoch: u32) -> Result<(), EpochAlreadySet> {
        self.sent_ledger
            .set_boot_epoch(epoch)
            .inspect_err(|_| error!("the boot epoch is already set; keeping the first"))
    }

    /// Whether this node can track the unicast traffic it originates: it has a
    /// boot epoch, and room to track with. Which links it does so on is
    /// [`track_data`](crate::features::LinkFeatures::track_data).
    pub fn tracks_own_traffic(&self) -> bool {
        self.boot_epoch().is_some()
    }

    /// The boot epoch this node numbers its own traffic under, or `None` while
    /// it cannot track any (see [`tracks_own_traffic`](Self::tracks_own_traffic)).
    /// A destination counts per epoch, so this pairs the counts of both ends.
    pub fn boot_epoch(&self) -> Option<u32> {
        self.sent_ledger.boot_epoch().filter(|_| TRACKED_DESTS != 0)
    }

    /// Whether some destination's numbers have run out, so that traffic to it
    /// goes untracked until the node restarts.
    pub fn delivery_seqnos_exhausted(&self) -> bool {
        self.sent_ledger.is_exhausted()
    }

    /// How much of this node's traffic arrived, per destination and first hop.
    pub fn delivery_by_first_hop(
        &self,
        now: Duration,
    ) -> impl Iterator<Item = FirstHopDelivery> + '_ {
        self.sent_ledger.first_hops(now)
    }

    /// What this node has received, per source that tracks its traffic.
    pub fn delivery_receipts(&self) -> impl Iterator<Item = SourceReceipts> + '_ {
        self.received_ledger.sources()
    }

    /// Destinations tracked, against the capacity for them.
    pub fn tracked_dest_occupancy(&self) -> (usize, usize) {
        (self.sent_ledger.occupancy(), TRACKED_DESTS)
    }

    /// Sources reported to, against the capacity for them.
    pub fn reporting_source_occupancy(&self) -> (usize, usize) {
        (self.received_ledger.occupancy(), REPORTING_SOURCES)
    }

    /// Sources this node stopped counting because they went quiet.
    pub fn reporting_sources_released(&self) -> u32 {
        self.received_ledger.released_idle()
    }

    /// Tracked packets that changed neither ledger, by reason.
    pub fn delivery_counters(&self) -> &DeliveryCounters {
        &self.delivery_counters
    }

    /// Time from `now` until [`poll_delivery`](Self::poll_delivery) next has
    /// work, or `None` while no tracked traffic is waiting.
    pub fn next_delivery_after(&self, now: Duration) -> Option<Duration> {
        if TRACKED_DESTS == 0 && REPORTING_SOURCES == 0 {
            return None;
        }
        // A locked node polls nothing, so a deadline would never be met.
        if self.auth_locked() {
            return None;
        }
        self.sent_ledger
            .next_deadline(now)
            .into_iter()
            .chain(self.received_ledger.next_deadline(now))
            .min()
    }

    /// Judge the frames whose report is overdue, then build one delivery report
    /// this node owes, if one is due. Call until it returns `None`.
    ///
    /// A report that cannot be sent is dropped and counted, not kept: its source
    /// judges those frames lost, the same as for a report lost on the way.
    pub fn poll_delivery<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        if (TRACKED_DESTS == 0 && REPORTING_SOURCES == 0) || self.auth_locked() {
            return None;
        }
        self.sent_ledger.poll(now);
        self.tell_delivery_alarms(now);
        while let Some((source, report)) = self.received_ledger.next_report(now) {
            if let Some((dst, len)) = self.pack_report(now, source, report, tx_buf) {
                return Some(LinkFrameData {
                    dst,
                    protocol: ETH_P_BATMAN,
                    payload: &tx_buf[..len],
                });
            }
            note(
                &mut self.delivery_counters.reports_unsent,
                "no route, key or room for a delivery report",
            );
        }
        None
    }

    /// Write `report` for `source` into `tx_buf`, returning its next hop and
    /// length.
    fn pack_report(
        &self,
        now: Duration,
        source: Mac,
        report: Report,
        tx_buf: &mut [u8],
    ) -> Option<(Mac, usize)> {
        let next_hop = self.resolve_next_hop(now, source)?;
        let Report {
            epoch,
            highest,
            bitmap,
        } = report;
        let (dest, orig) = (source, self.batman.self_ident);
        let len = match self.auth.as_ref() {
            Some(auth) => put(
                tx_buf,
                &BatmanDeliveryReportPacket {
                    packet_type: BatmanPacketType::DeliveryReport.as_u8(),
                    version: BATMAN_VERSION,
                    ttl: TTL,
                    dest,
                    orig,
                    epoch: epoch.to_be(),
                    highest: highest.to_be(),
                    bitmap: bitmap.to_be(),
                    tag: auth.tag_report(source, epoch, highest, bitmap)?,
                },
            ),
            None => put(
                tx_buf,
                &BatmanDeliveryReportOpenPacket {
                    packet_type: BatmanPacketType::DeliveryReportOpen.as_u8(),
                    version: BATMAN_VERSION,
                    ttl: TTL,
                    dest,
                    orig,
                    epoch: epoch.to_be(),
                    highest: highest.to_be(),
                    bitmap: bitmap.to_be(),
                },
            ),
        }?;
        Some((next_hop, len))
    }

    /// Raise or clear the alarm of every first hop whose verdicts changed it, and
    /// tell the engine, which ranks a failing one last (design 71). Not on an open
    /// mesh, where anybody can forge a report.
    fn tell_delivery_alarms(&mut self, now: Duration) {
        if TRACKED_DESTS == 0 {
            return;
        }
        let subject = |hop: Mac| Subject::Node(NodeId::new(hop.as_bytes()));
        let trusted = self.auth.is_some();
        self.sent_ledger.take_alarms(now, |alarm| match alarm {
            HopAlarm::Failing {
                dest,
                first_hop,
                ratio,
            } => {
                debug!(?dest, ?first_hop, ratio, "data is not being delivered");
                wayfinder_alarm::alarm!(
                    Severity::Warning,
                    AlarmKind::DataNotDelivered,
                    subject(first_hop),
                    "dest={} arrived={}%",
                    NodeId::new(dest.as_bytes()),
                    u32::from(ratio) * 100 / 255
                );
                if trusted {
                    self.batman.note_failing(now, dest, first_hop, true);
                }
            }
            HopAlarm::Cleared { dest, first_hop } => {
                if trusted {
                    self.batman.note_failing(now, dest, first_hop, false);
                }
            }
            HopAlarm::Recovered { first_hop } => {
                debug!(?first_hop, "data is being delivered again");
                wayfinder_alarm::clear(AlarmKind::DataNotDelivered, &subject(first_hop));
            }
        });
    }

    /// Tell the engine which next hops are failing for the originator of `ogm`,
    /// which it has just handled: that may have added a path, and a relay must not
    /// clear its record by keeping silent until its old one is gone.
    pub(crate) fn mark_failing_paths(&mut self, now: Duration, ogm: &[u8]) {
        if TRACKED_DESTS == 0 || self.auth.is_none() {
            return;
        }
        if let Ok((ogm, _)) = batman::wire::BatmanOgmPacket::ref_from_prefix(ogm) {
            for hop in self.sent_ledger.failing_hops(ogm.orig) {
                self.batman.note_failing(now, ogm.orig, hop, true);
            }
        }
    }

    /// Take back `packet`, a tracked data packet that was built and then could
    /// not be sent. Its destination could
    /// only have reported it lost, which would blame a neighbour that never saw
    /// it.
    ///
    /// Any packet that is not this node's own tracked data is ignored.
    pub fn void_tracked(&mut self, packet: &[u8]) {
        if TRACKED_DESTS == 0 {
            return;
        }
        let (orig, dest, epoch, seqno) =
            if packet.first() == Some(&BatmanPacketType::UnicastTracked.as_u8()) {
                let Ok((pkt, _)) = BatmanUnicastTrackedPacket::ref_from_prefix(packet) else {
                    return;
                };
                (pkt.orig, pkt.dest, pkt.epoch, pkt.seqno)
            } else if packet.first() == Some(&BatmanPacketType::UnicastTrackedOpen.as_u8()) {
                let Ok((pkt, _)) = BatmanUnicastTrackedOpenPacket::ref_from_prefix(packet) else {
                    return;
                };
                (pkt.orig, pkt.dest, pkt.epoch, pkt.seqno)
            } else {
                return;
            };
        let stamp = Stamp {
            epoch: u32::from_be(epoch),
            seqno: u32::from_be(seqno),
        };
        if orig == self.batman.self_ident && self.sent_ledger.void(dest, stamp) {
            note(
                &mut self.delivery_counters.data_unsent,
                "tracked data that could not be sent",
            );
        }
    }

    /// Count data to `dest` that goes untracked because of its link.
    pub(crate) fn count_untracked(&mut self, dest: Mac) {
        self.sent_ledger.count_untracked(dest);
        let count = &mut self.delivery_counters.data_sent_untracked;
        *count = count.saturating_add(1);
    }

    /// Per tracked destination, the data that went to it untracked, over links
    /// with [`track_data`](crate::features::LinkFeatures::track_data) off, since
    /// tracking of it began.
    pub fn untracked_by_dest(&self) -> impl Iterator<Item = (Mac, u32)> + '_ {
        self.sent_ledger.untracked()
    }

    /// Length of the header tracked data carries on this mesh.
    pub(crate) fn tracked_header_len(&self) -> usize {
        if self.auth.is_some() {
            core::mem::size_of::<BatmanUnicastTrackedPacket>()
        } else {
            core::mem::size_of::<BatmanUnicastTrackedOpenPacket>()
        }
    }

    /// Number `payload` and write it into `tx_buf` as tracked data for `dest`,
    /// returning its length. The caller has checked that it fits, and sends it.
    ///
    /// `None` when the numbers for `dest` have run out, and it goes untracked.
    pub(crate) fn pack_tracked_data(
        &mut self,
        now: Duration,
        dest: Mac,
        next_hop: Mac,
        payload: &[u8],
        tx_buf: &mut [u8],
    ) -> Option<usize> {
        let stamp = self.sent_ledger.stamp(now, dest, next_hop)?;
        let (epoch, seqno) = (stamp.epoch, stamp.seqno);
        let orig = self.batman.self_ident;
        let header_len = match self.auth.as_ref() {
            Some(auth) => put(
                tx_buf,
                &BatmanUnicastTrackedPacket {
                    packet_type: BatmanPacketType::UnicastTracked.as_u8(),
                    version: BATMAN_VERSION,
                    ttl: TTL,
                    dest,
                    orig,
                    epoch: epoch.to_be(),
                    seqno: seqno.to_be(),
                    // Without a key the frame still goes, and reads as lost
                    // (design 46 §4.4).
                    tag: auth
                        .tag_data(dest, epoch, seqno, payload)
                        .unwrap_or_default(),
                },
            ),
            None => put(
                tx_buf,
                &BatmanUnicastTrackedOpenPacket {
                    packet_type: BatmanPacketType::UnicastTrackedOpen.as_u8(),
                    version: BATMAN_VERSION,
                    ttl: TTL,
                    dest,
                    orig,
                    epoch: epoch.to_be(),
                    seqno: seqno.to_be(),
                },
            ),
        }?;
        let total = header_len + payload.len();
        tx_buf.get_mut(header_len..total)?.copy_from_slice(payload);
        Some(total)
    }

    /// Record a data packet that ended here, if it is a tracked one and its
    /// source can be believed. Any other type is ignored.
    pub(crate) fn count_tracked_data(
        &mut self,
        now: Duration,
        packet_type: Option<BatmanPacketType>,
        packet: &[u8],
    ) {
        if REPORTING_SOURCES == 0 {
            return;
        }
        let (orig, epoch, seqno, verdict) = match packet_type {
            Some(BatmanPacketType::UnicastTracked) => {
                let Ok((hdr, payload)) = BatmanUnicastTrackedPacket::ref_from_prefix(packet) else {
                    return;
                };
                let (epoch, seqno) = (u32::from_be(hdr.epoch), u32::from_be(hdr.seqno));
                let verdict = match self.auth.as_ref() {
                    Some(auth) => auth.verify_data(hdr.orig, epoch, seqno, payload, &hdr.tag),
                    None => EndToEndVerdict::NoKey,
                };
                (hdr.orig, epoch, seqno, verdict)
            }
            Some(BatmanPacketType::UnicastTrackedOpen) => {
                let Ok((hdr, _)) = BatmanUnicastTrackedOpenPacket::ref_from_prefix(packet) else {
                    return;
                };
                (
                    hdr.orig,
                    u32::from_be(hdr.epoch),
                    u32::from_be(hdr.seqno),
                    self.judge_untagged(hdr.orig),
                )
            }
            _ => return,
        };
        let counters = &mut self.delivery_counters;
        match verdict {
            EndToEndVerdict::Verified => {}
            EndToEndVerdict::BadTag => {
                return note(&mut counters.data_unverified, "tracked data not verified");
            }
            EndToEndVerdict::NoKey => {
                return note(&mut counters.data_no_key, "no key for tracked data");
            }
        }
        match self.received_ledger.count(now, orig, epoch, seqno) {
            Ok(()) => {}
            Err(Uncounted::OlderEpoch) => note(
                &mut counters.data_older_epoch,
                "tracked data from an earlier boot",
            ),
            Err(Uncounted::NoFreeRow) => note(
                &mut counters.data_no_free_row,
                "no free row to count tracked data",
            ),
        }
    }

    /// Judge this node's own traffic by a report that ended here, if the
    /// reporter can be believed.
    pub(crate) fn ingest_delivery_report(
        &mut self,
        now: Duration,
        packet_type: BatmanPacketType,
        packet: &[u8],
    ) {
        if TRACKED_DESTS == 0 {
            return trace_drop("delivery report for a node that tracks nothing");
        }
        let (reporter, report, verdict) = if packet_type == BatmanPacketType::DeliveryReport {
            let Ok((pkt, _)) = BatmanDeliveryReportPacket::ref_from_prefix(packet) else {
                return;
            };
            let report = Report {
                epoch: u32::from_be(pkt.epoch),
                highest: u32::from_be(pkt.highest),
                bitmap: u64::from_be(pkt.bitmap),
            };
            let verdict = match self.auth.as_ref() {
                Some(auth) => auth.verify_report(
                    pkt.orig,
                    report.epoch,
                    report.highest,
                    report.bitmap,
                    &pkt.tag,
                ),
                None => EndToEndVerdict::NoKey,
            };
            (pkt.orig, report, verdict)
        } else {
            let Ok((pkt, _)) = BatmanDeliveryReportOpenPacket::ref_from_prefix(packet) else {
                return;
            };
            let report = Report {
                epoch: u32::from_be(pkt.epoch),
                highest: u32::from_be(pkt.highest),
                bitmap: u64::from_be(pkt.bitmap),
            };
            (pkt.orig, report, self.judge_untagged(pkt.orig))
        };
        let counters = &mut self.delivery_counters;
        match verdict {
            EndToEndVerdict::Verified => {}
            EndToEndVerdict::BadTag => {
                return note(
                    &mut counters.reports_unverified,
                    "delivery report not verified",
                );
            }
            EndToEndVerdict::NoKey => {
                return note(&mut counters.reports_no_key, "no key for a delivery report");
            }
        }
        trace!(
            ?reporter,
            epoch = report.epoch,
            highest = report.highest,
            "delivery report"
        );
        match self.sent_ledger.apply_report(now, reporter, report) {
            Ok(()) => self.tell_delivery_alarms(now),
            Err(ReportRefused::WrongEpoch) => note(
                &mut counters.reports_wrong_epoch,
                "delivery report about another boot",
            ),
            Err(ReportRefused::AheadOfSource) => note(
                &mut counters.reports_ahead,
                "delivery report ahead of its source",
            ),
            Err(ReportRefused::NoRow) => note(
                &mut counters.reports_no_row,
                "delivery report for an untracked destination",
            ),
        }
    }

    /// What to make of a packet that carries no end-to-end tag and names `orig`
    /// as its sender. Nothing on an authenticated mesh, where a relay may have
    /// stripped the tag. On an open one it is taken at its word, short of a
    /// sender that cannot exist.
    fn judge_untagged(&self, orig: Mac) -> EndToEndVerdict {
        if self.auth.is_some() || orig.is_multicast() || orig == self.batman.self_ident {
            EndToEndVerdict::BadTag
        } else {
            EndToEndVerdict::Verified
        }
    }

    /// Empty both ledgers, because the mesh they were learned on changed. No
    /// number is reused afterwards.
    pub(crate) fn forget_deliveries(&mut self) {
        if TRACKED_DESTS != 0 {
            self.sent_ledger.clear();
            // At once, because a revoked node never polls again. With no rows
            // left, the ledger does not read the time. The engine's selection
            // would, but it is told nothing with auth gone, and is reset with a
            // new one.
            self.tell_delivery_alarms(Duration::ZERO);
        }
        if REPORTING_SOURCES != 0 {
            self.received_ledger.clear();
        }
    }
}

/// Write `header` at the front of `buf`, returning its length, or `None` if it
/// does not fit.
fn put<T: IntoBytes + zerocopy::Immutable>(buf: &mut [u8], header: &T) -> Option<usize> {
    let bytes = header.as_bytes();
    buf.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::testutil::admit_each_other;
    use crate::auth::testutil::mac;
    use crate::auth::testutil::member;
    use crate::features::LinkFeatures;
    use wayfinder_auth::Authority;

    crate::define_profile! {
        /// The default capacities, with room to track two flows each way.
        pub tracking {
            originators: 128,
            interfaces: 8,
            mcast_members: 64,
            local_mcast: 16,
            ident_table: 128,
            ident_live: 100,
            link_quality: 64,
            neighbor_keys: 64,
            revoked: 32,
            in_flight_cert_requests: 16,
            pending_replies: 16,
            max_frame_len: 2048,
            tracked_dests: 2,
            reporting_sources: 2,
        }
    }

    type Router = crate::router_for!(tracking);

    const EPOCH: u32 = 7;
    const PAYLOAD: &[u8] = b"an encapsulated host frame";

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// Full participation, with delivery tracking on.
    fn track() -> LinkFeatures {
        LinkFeatures {
            track_data: true,
            ..LinkFeatures::default()
        }
    }

    /// Let `router` hear `from` on interface `idx`, so that it knows where to
    /// reach it.
    fn hear(router: &mut Router, idx: usize, from: Mac) {
        let header = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: TTL,
            dest: router.self_ident(),
        };
        receive_on(router, 0, idx, from, header.as_bytes());
    }

    /// Two routers one hop apart. `source` has a boot epoch and tracks what it
    /// sends to `sink`.
    struct Pair {
        source: Router,
        sink: Router,
    }

    impl Pair {
        fn open() -> Self {
            let mut source = Router::with_capacities(mac(1));
            source.set_boot_epoch(EPOCH).expect("first epoch");
            source.set_link_features(0, track());
            hear(&mut source, 0, mac(2));
            let sink = Router::with_capacities(mac(2));
            Self { source, sink }
        }

        /// The same pair on an authenticated mesh, holding each other's keys.
        fn authenticated() -> Self {
            let mut pair = Self::open();
            let authority = Authority::from_seed(&[9; 32], 0xABCD);
            let mut s = member(&authority, 1, mac(1), 1_000_000);
            let mut d = member(&authority, 2, mac(2), 1_000_000);
            admit_each_other(&mut s, mac(1), &mut d, mac(2));
            pair.source.set_auth(s);
            pair.sink.set_auth(d);
            hear(&mut pair.source, 0, mac(2));
            hear(&mut pair.source, 0, mac(3));
            pair
        }

        /// Send one host frame from `source` to `sink`, without delivering it.
        fn send(&mut self, now: u64) -> Vec<u8> {
            send(&mut self.source, now, mac(2)).expect("sent")
        }

        /// Deliver `packet` to `sink`, returning what its host was handed.
        fn deliver(&mut self, now: u64, packet: &[u8]) -> Option<Vec<u8>> {
            receive(&mut self.sink, now, mac(1), packet)
        }

        /// Carry every report `sink` has due back to `source`, returning them.
        fn report(&mut self, now: u64) -> Vec<Vec<u8>> {
            let reports = drain(&mut self.sink, now);
            for packet in &reports {
                let to_host = receive(&mut self.source, now, mac(2), packet);
                assert_eq!(to_host, None, "a report never reaches the host");
            }
            reports
        }
    }

    fn send(router: &mut Router, now: u64, dest: Mac) -> Result<Vec<u8>, LocalSendError> {
        let mut buf = [0u8; 256];
        router
            .handle_local(at(now), dest, PAYLOAD, &mut buf)
            .map(|frame| frame.payload.to_vec())
    }

    fn receive(router: &mut Router, now: u64, from: Mac, packet: &[u8]) -> Option<Vec<u8>> {
        receive_on(router, now, 0, from, packet)
    }

    fn receive_on(
        router: &mut Router,
        now: u64,
        idx: usize,
        from: Mac,
        packet: &[u8],
    ) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&router.self_ident().0);
        bytes.extend_from_slice(&from.0);
        bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        bytes.extend_from_slice(packet);
        let frame = LinkFrame::ref_from_bytes(&bytes).expect("link frame");
        let mut buf = [0u8; 256];
        let outcome = router.handle_frame(at(now), idx, frame, &mut buf, &mut ());
        assert!(outcome.forward.is_none(), "the packet ends here");
        outcome.deliver_local.map(<[u8]>::to_vec)
    }

    fn drain(router: &mut Router, now: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        while let Some(frame) = router.poll_delivery(at(now), &mut buf) {
            assert_eq!(frame.protocol, ETH_P_BATMAN);
            out.push(frame.payload.to_vec());
        }
        out
    }

    fn received(router: &Router) -> u32 {
        router.delivery_receipts().map(|r| r.received).sum()
    }

    #[test]
    fn without_a_boot_epoch_data_goes_untracked() {
        let mut router = Router::with_capacities(mac(1));
        assert!(!router.tracks_own_traffic());
        hear(&mut router, 0, mac(2));
        let packet = send(&mut router, 0, mac(2)).expect("sent");
        assert_eq!(packet[0], BatmanPacketType::Unicast.as_u8());
        assert_eq!(router.tracked_dest_occupancy(), (0, 2));
        assert_eq!(router.next_delivery_after(at(0)), None);
    }

    #[test]
    fn a_router_with_no_rows_never_tracks() {
        let mut router = CentralRouter::new(mac(1));
        router.set_boot_epoch(EPOCH).expect("first epoch");
        assert!(!router.tracks_own_traffic());
        let mut buf = [0u8; 256];
        // `hear`, for the default profile: `mac(2)` is a neighbour, not a host
        // that would be flooded.
        let header = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: TTL,
            dest: mac(1),
        };
        let mut bytes = [mac(1).0, mac(2).0].concat();
        bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        bytes.extend_from_slice(header.as_bytes());
        let frame = LinkFrame::ref_from_bytes(&bytes).expect("link frame");
        router.handle_frame(at(0), 0, frame, &mut buf, &mut ());
        let frame = router
            .handle_local(at(0), mac(2), PAYLOAD, &mut buf)
            .expect("sent");
        assert_eq!(frame.payload[0], BatmanPacketType::Unicast.as_u8());
    }

    #[test]
    fn the_boot_epoch_is_fixed_once_set() {
        let mut pair = Pair::open();
        assert_eq!(pair.source.set_boot_epoch(EPOCH + 1), Err(EpochAlreadySet));
        let packet = pair.send(0);
        let (hdr, _) = BatmanUnicastTrackedOpenPacket::read_from_prefix(&packet).expect("header");
        assert_eq!({ hdr.epoch }, EPOCH.to_be());
    }

    #[test]
    fn open_mesh_data_is_numbered_delivered_and_reported() {
        let mut pair = Pair::open();
        for seqno in 0..16u32 {
            let packet = pair.send(0);
            let (hdr, inner) =
                BatmanUnicastTrackedOpenPacket::read_from_prefix(&packet).expect("header");
            assert_eq!(
                hdr.packet_type,
                BatmanPacketType::UnicastTrackedOpen.as_u8()
            );
            assert_eq!((hdr.dest, hdr.orig), (mac(2), mac(1)));
            assert_eq!({ hdr.epoch }, EPOCH.to_be());
            assert_eq!({ hdr.seqno }, seqno.to_be());
            assert_eq!(inner, PAYLOAD);
            assert_eq!(pair.deliver(0, &packet).as_deref(), Some(PAYLOAD));
        }
        let reports = pair.report(10);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].len(), 31);
        let row = pair
            .source
            .delivery_by_first_hop(at(10))
            .next()
            .expect("row");
        assert_eq!((row.dest, row.first_hop), (mac(2), mac(2)));
        assert_eq!((row.sent, row.delivered, row.judged), (16, 16, 16));
        assert_eq!(
            pair.source.delivery_counters(),
            &DeliveryCounters::default()
        );
        assert_eq!(pair.sink.delivery_counters(), &DeliveryCounters::default());
    }

    #[test]
    fn authenticated_data_is_tagged_and_its_report_accepted() {
        let mut pair = Pair::authenticated();
        for _ in 0..16 {
            let packet = pair.send(0);
            assert_eq!(packet[0], BatmanPacketType::UnicastTracked.as_u8());
            assert_eq!(pair.deliver(0, &packet).as_deref(), Some(PAYLOAD));
        }
        let reports = pair.report(10);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].len(), 47);
        let row = pair
            .source
            .delivery_by_first_hop(at(10))
            .next()
            .expect("row");
        assert_eq!((row.sent, row.delivered), (16, 16));
        assert_eq!(
            pair.source.delivery_counters(),
            &DeliveryCounters::default()
        );
    }

    /// Design 46 §4.4: it reads as lost, which is the safe direction.
    #[test]
    fn data_to_a_destination_with_no_key_goes_with_a_zero_tag() {
        let mut pair = Pair::authenticated();
        let packet = send(&mut pair.source, 0, mac(3)).expect("sent");
        let (hdr, _) = BatmanUnicastTrackedPacket::read_from_prefix(&packet).expect("header");
        assert_eq!(hdr.packet_type, BatmanPacketType::UnicastTracked.as_u8());
        assert_eq!(hdr.tag, [0; 8]);
    }

    /// Design 46 test 5b: delivered as today, and not counted.
    #[test]
    fn altered_data_is_delivered_but_not_counted() {
        let mut pair = Pair::authenticated();
        let good = pair.send(0);
        let epoch = core::mem::offset_of!(BatmanUnicastTrackedPacket, epoch);
        let seqno = core::mem::offset_of!(BatmanUnicastTrackedPacket, seqno);
        let last = good.len() - 1;
        for (n, at) in [epoch + 3, seqno + 3, last].into_iter().enumerate() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(pair.deliver(0, &bad).is_some());
            let counters = pair.sink.delivery_counters();
            assert_eq!(counters.data_unverified, n as u32 + 1);
        }
        assert_eq!(received(&pair.sink), 0);

        // An unknown source is told apart: that is a full key cache, or a
        // stranger, and not a forgery.
        let mut stranger = good.clone();
        let orig = core::mem::offset_of!(BatmanUnicastTrackedPacket, orig);
        stranger[orig..orig + 6].copy_from_slice(&mac(3).0);
        assert!(pair.deliver(0, &stranger).is_some());
        assert_eq!(pair.sink.delivery_counters().data_no_key, 1);
        assert_eq!(pair.sink.reporting_source_occupancy(), (0, 2));
    }

    #[test]
    fn data_with_its_tag_stripped_is_not_counted_on_an_authenticated_mesh() {
        let mut pair = Pair::authenticated();
        let tagged = pair.send(0);
        let mut stripped = tagged[..23].to_vec();
        stripped[0] = BatmanPacketType::UnicastTrackedOpen.as_u8();
        stripped.extend_from_slice(PAYLOAD);
        assert_eq!(pair.deliver(0, &stripped).as_deref(), Some(PAYLOAD));
        assert_eq!(received(&pair.sink), 0);
        assert_eq!(pair.sink.delivery_counters().data_unverified, 1);
    }

    #[test]
    fn an_open_mesh_does_not_count_impossible_sources() {
        let mut pair = Pair::open();
        let good = pair.send(0);
        let orig = core::mem::offset_of!(BatmanUnicastTrackedOpenPacket, orig);
        for claimed in [Mac::BROADCAST, Mac([1, 0, 0x5e, 0, 0, 1]), mac(2)] {
            let mut bad = good.clone();
            bad[orig..orig + 6].copy_from_slice(&claimed.0);
            pair.deliver(0, &bad);
        }
        assert_eq!(pair.sink.reporting_source_occupancy(), (0, 2));
        assert_eq!(pair.sink.delivery_counters().data_unverified, 3);
    }

    #[test]
    fn frames_the_ledger_refuses_are_counted_by_reason() {
        let mut pair = Pair::open();
        let old = pair.send(0);
        let epoch = core::mem::offset_of!(BatmanUnicastTrackedOpenPacket, epoch);
        let orig = core::mem::offset_of!(BatmanUnicastTrackedOpenPacket, orig);
        let mut new = old.clone();
        new[epoch + 3] += 1;
        pair.deliver(0, &new);
        pair.deliver(0, &old);
        assert_eq!(pair.sink.delivery_counters().data_older_epoch, 1);
        for n in [3, 4] {
            let mut other = old.clone();
            other[orig..orig + 6].copy_from_slice(&mac(n).0);
            pair.deliver(0, &other);
        }
        assert_eq!(pair.sink.delivery_counters().data_no_free_row, 1);
        assert_eq!(pair.sink.reporting_source_occupancy(), (2, 2));
    }

    #[test]
    fn a_report_that_does_not_verify_changes_nothing() {
        let mut pair = Pair::authenticated();
        for _ in 0..16 {
            let packet = pair.send(0);
            pair.deliver(0, &packet);
        }
        let good = drain(&mut pair.sink, 10).pop().expect("report");

        let mut forged = good.clone();
        forged[core::mem::offset_of!(BatmanDeliveryReportPacket, bitmap)] ^= 1;
        receive(&mut pair.source, 10, mac(2), &forged);
        let mut stripped = good[..31].to_vec();
        stripped[0] = BatmanPacketType::DeliveryReportOpen.as_u8();
        receive(&mut pair.source, 10, mac(2), &stripped);
        assert_eq!(pair.source.delivery_counters().reports_unverified, 2);
        let judged = |r: &Router| r.delivery_by_first_hop(at(10)).map(|r| r.judged).max();
        assert_eq!(judged(&pair.source), Some(0));

        receive(&mut pair.source, 10, mac(2), &good);
        assert_eq!(judged(&pair.source), Some(16));
    }

    #[test]
    fn reports_the_ledger_refuses_are_counted_by_reason() {
        let mut pair = Pair::open();
        let packet = pair.send(0);
        pair.deliver(0, &packet);
        let good = drain(&mut pair.sink, 5_000).pop().expect("report");
        let field = |offset: usize| {
            let mut bad = good.clone();
            bad[offset] ^= 1;
            bad
        };
        let epoch = field(core::mem::offset_of!(BatmanDeliveryReportOpenPacket, epoch) + 3);
        let ahead = field(core::mem::offset_of!(BatmanDeliveryReportOpenPacket, highest) + 3);
        let no_row = field(core::mem::offset_of!(BatmanDeliveryReportOpenPacket, orig) + 5);
        for bad in [epoch, ahead, no_row] {
            receive(&mut pair.source, 10, mac(2), &bad);
        }
        let counters = pair.source.delivery_counters();
        assert_eq!(
            (
                counters.reports_wrong_epoch,
                counters.reports_ahead,
                counters.reports_no_row
            ),
            (1, 1, 1)
        );
    }

    /// A link that takes no data teaches the ledgers nothing either way.
    #[test]
    fn a_link_with_rx_data_off_feeds_neither_ledger() {
        let off = LinkFeatures {
            rx_data: false,
            ..track()
        };
        let mut pair = Pair::open();
        let packet = pair.send(0);
        pair.deliver(0, &packet);
        let report = drain(&mut pair.sink, 2_000).pop().expect("report");

        pair.source.set_link_features(0, off);
        receive(&mut pair.source, 2_000, mac(2), &report);
        let judged = |r: &Router| r.delivery_by_first_hop(at(2_000)).map(|r| r.judged).max();
        assert_eq!(judged(&pair.source), Some(0));

        pair.sink.set_link_features(0, off);
        let packet = pair.send(2_000);
        assert_eq!(pair.deliver(2_000, &packet), None);
        assert_eq!(received(&pair.sink), 1);
    }

    /// Design 46 test 2c.
    #[test]
    fn only_a_link_set_to_track_is_tracked() {
        let mut source = Router::with_capacities(mac(1));
        source.set_boot_epoch(EPOCH).expect("first epoch");
        source.set_link_features(0, track());
        source.set_link_features(1, LinkFeatures::default());
        hear(&mut source, 0, mac(2));
        hear(&mut source, 1, mac(3));

        let mut buf = [0u8; 256];
        let frame = source
            .handle_local(at(0), mac(2), PAYLOAD, &mut buf)
            .expect("sent");
        assert_eq!(
            (frame.payload[0], frame.egress),
            (BatmanPacketType::UnicastTrackedOpen.as_u8(), Some(0))
        );
        let frame = source
            .handle_local(at(0), mac(3), PAYLOAD, &mut buf)
            .expect("sent");
        assert_eq!(
            (frame.payload[0], frame.egress),
            (BatmanPacketType::Unicast.as_u8(), Some(1))
        );
        assert_eq!(source.tracked_dest_occupancy(), (1, 2));
        assert_eq!(source.delivery_counters().data_sent_untracked, 1);

        // Turned on at runtime, under the same epoch.
        source.set_link_features(1, track());
        let packet = send(&mut source, 0, mac(3)).expect("sent");
        assert_eq!(packet[0], BatmanPacketType::UnicastTrackedOpen.as_u8());
        assert_eq!(source.delivery_counters().data_sent_untracked, 1);
    }

    #[test]
    fn a_link_that_carries_no_data_refuses_it_before_it_takes_a_number() {
        for track_data in [true, false] {
            let mut pair = Pair::open();
            let gated = LinkFeatures {
                tx_data: false,
                track_data,
                ..LinkFeatures::default()
            };
            pair.source.set_link_features(0, gated);
            let refused = send(&mut pair.source, 0, mac(2));
            assert_eq!(refused, Err(LocalSendError::TxGated));
            assert_eq!(pair.source.tracked_dest_occupancy(), (0, 2));
        }
    }

    /// Refused for its class, a frame of this node's own is counted on its
    /// link like a relayed one (design 72 §3.6).
    #[test]
    fn own_data_below_the_lowest_class_is_refused_and_counted() {
        let mut pair = Pair::open();
        pair.source.set_link_features(
            0,
            LinkFeatures {
                tx_priority_min: Some(crate::class::TrafficClass::Urgent),
                ..track()
            },
        );
        let refused = send(&mut pair.source, 0, mac(2));
        assert_eq!(refused, Err(LocalSendError::TxGated));
        assert_eq!(
            pair.source.interface_class_drops(0),
            Some(crate::load::ClassDrops { bulk: 0, normal: 1 })
        );
    }

    /// Nothing would send it, so nothing may count on it.
    #[test]
    fn data_with_no_interface_to_leave_on_goes_untracked() {
        let mut pair = Pair::open();
        let mut buf = [0u8; 256];
        // Unknown to the router, `mac(7)` could be a host behind any node, so
        // it is flooded (see `crate::hosts`).
        let frame = pair
            .source
            .handle_local(at(0), mac(7), PAYLOAD, &mut buf)
            .expect("built");
        assert_eq!(
            (frame.payload[0], frame.egress),
            (BatmanPacketType::Bcast.as_u8(), None)
        );
        assert_eq!(pair.source.tracked_dest_occupancy(), (0, 2));
    }

    /// Bulk leaves as plain unicast even where `track_data` is on: it is dropped
    /// on purpose, here or on a relay, and counted it would raise a delivery
    /// alarm about a good next hop (design 72 §3.4).
    #[test]
    fn bulk_with_track_data_leaves_as_plain_unicast() {
        let mut pair = Pair::open();
        let packet = pair.send(0);
        assert_ne!(
            packet[0],
            BatmanPacketType::Unicast.as_u8(),
            "unmarked is tracked"
        );
        let mut bulk = [0u8; 34];
        bulk[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        bulk[14] = 0x45;
        bulk[15] = 8 << 2; // CS1
        let mut buf = [0u8; 256];
        let frame = pair
            .source
            .handle_local(at(0), mac(2), &bulk, &mut buf)
            .expect("sent");
        assert_eq!(
            (frame.payload[0], frame.egress),
            (BatmanPacketType::Unicast.as_u8(), Some(0))
        );
        assert_eq!(
            pair.source.sent_ledger.untracked().collect::<Vec<_>>(),
            vec![(mac(2), 0)],
            "bulk is untracked by class, not because its link does not track"
        );
    }

    /// Without an epoch nothing is pinned, so a node that never tracks sends
    /// exactly as it did.
    #[test]
    fn a_node_with_no_epoch_leaves_the_interface_to_its_shell() {
        let mut router = Router::with_capacities(mac(1));
        router.set_link_features(0, track());
        hear(&mut router, 0, mac(2));
        let mut buf = [0u8; 256];
        let frame = router
            .handle_local(at(0), mac(2), PAYLOAD, &mut buf)
            .expect("sent");
        assert_eq!(
            (frame.payload[0], frame.egress),
            (BatmanPacketType::Unicast.as_u8(), None)
        );
    }

    #[test]
    fn a_frame_too_big_for_its_link_is_voided_at_its_source_only() {
        for build in [Pair::open, Pair::authenticated] {
            let mut pair = build();
            let packet = pair.send(0);
            pair.sink.void_tracked(&packet);
            assert_eq!(pair.sink.delivery_counters().data_unsent, 0);
            pair.source.void_tracked(&packet);
            assert_eq!(pair.source.delivery_counters().data_unsent, 1);
            assert_eq!(pair.source.next_delivery_after(at(0)), None);
        }
    }

    #[test]
    fn lost_data_raises_an_alarm_about_the_first_hop() {
        use wayfinder_alarm::AlarmKind;
        use wayfinder_alarm::NodeId;
        use wayfinder_alarm::SharedBoard;
        use wayfinder_alarm::Subject;

        let board = std::sync::Arc::new(SharedBoard::new());
        let hop = Subject::Node(NodeId::new(&mac(2).0));
        let mut pair = Pair::open();
        wayfinder_alarm::with_board(&board, || {
            for _ in 0..16 {
                pair.send(0);
            }
            drain(&mut pair.source, 60_000);
        });
        let alarms = board.snapshot().alarms;
        assert_eq!(alarms.len(), 1);
        assert_eq!(
            (alarms[0].kind, alarms[0].subject),
            (AlarmKind::DataNotDelivered, hop)
        );

        wayfinder_alarm::with_board(&board, || {
            for _ in 0..32 {
                let packet = pair.send(60_000);
                pair.deliver(60_000, &packet);
            }
            pair.report(60_100);
        });
        assert!(board.snapshot().alarms.is_empty(), "it delivers again");
    }

    /// The alarm goes at once: a revoked node is inert, and would never get
    /// round to it.
    #[test]
    fn a_revoked_node_takes_its_delivery_alarms_down() {
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut pair = Pair::authenticated();
        wayfinder_alarm::with_board(&board, || {
            for _ in 0..16 {
                pair.send(0);
            }
            drain(&mut pair.source, 60_000);
            assert_eq!(board.snapshot().alarms.len(), 1);
            let record = authority.revoke(mac(1), 100, 1_000_000);
            pair.source.note_self_revoked(record);
        });
        let alarms = board.snapshot().alarms;
        assert!(
            alarms
                .iter()
                .all(|a| a.kind != wayfinder_alarm::AlarmKind::DataNotDelivered)
        );
    }

    #[test]
    fn floods_and_groups_are_not_tracked() {
        let mut pair = Pair::open();
        for dest in [Mac::BROADCAST, Mac([1, 0, 0x5e, 0, 0, 1])] {
            send(&mut pair.source, 0, dest).expect("sent");
        }
        assert_eq!(pair.source.tracked_dest_occupancy(), (0, 2));
    }

    /// A frame that is never sent must not take a number: it would be judged
    /// lost and charged to a neighbour that never saw it.
    #[test]
    fn a_frame_that_does_not_fit_takes_no_number() {
        let mut pair = Pair::open();
        let mut buf = [0u8; 22];
        let refused = pair.source.handle_local(at(0), mac(2), PAYLOAD, &mut buf);
        assert!(matches!(refused, Err(LocalSendError::BufferTooSmall)));
        assert_eq!(pair.source.tracked_dest_occupancy(), (0, 2));
        assert_eq!(pair.source.oversize_drops(), 1);
    }

    #[test]
    fn unreported_data_is_judged_lost_in_time() {
        let mut pair = Pair::open();
        pair.send(0);
        assert_eq!(pair.source.next_delivery_after(at(0)), Some(at(9_000)));
        assert!(drain(&mut pair.source, 9_000).is_empty());
        let row = pair
            .source
            .delivery_by_first_hop(at(9_000))
            .next()
            .expect("row");
        assert_eq!((row.judged, row.delivered), (1, 0));
        assert_eq!(pair.source.next_delivery_after(at(9_000)), None);
    }

    /// Design 46 test 5d. What an open mesh taught the ledgers says nothing on
    /// an authenticated one.
    #[test]
    fn a_new_credential_empties_both_ledgers_and_reuses_no_number() {
        let mut pair = Pair::open();
        for _ in 0..3 {
            let packet = pair.send(0);
            pair.deliver(0, &packet);
        }
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        pair.source
            .set_auth(member(&authority, 1, mac(1), 1_000_000));
        pair.sink.set_auth(member(&authority, 2, mac(2), 1_000_000));
        hear(&mut pair.source, 0, mac(2));
        assert_eq!(pair.source.tracked_dest_occupancy(), (0, 2));
        assert_eq!(pair.sink.reporting_source_occupancy(), (0, 2));
        let packet = pair.send(1);
        let (hdr, _) = BatmanUnicastTrackedPacket::read_from_prefix(&packet).expect("header");
        assert_eq!(
            ({ hdr.epoch }, { hdr.seqno }),
            (EPOCH.to_be(), 3u32.to_be())
        );
    }

    #[test]
    fn a_revoked_node_forgets_its_flows_and_asks_for_no_wakeup() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut pair = Pair::authenticated();
        let packet = pair.send(0);
        pair.deliver(0, &packet);
        let record = authority.revoke(mac(2), 100, 1_000_000);
        pair.sink.note_self_revoked(record);
        assert_eq!(pair.sink.reporting_source_occupancy(), (0, 2));
        assert_eq!(pair.sink.next_delivery_after(at(0)), None);
        assert!(drain(&mut pair.sink, 10_000).is_empty());
    }

    /// With no key left for the source, the report is dropped, not retried: a
    /// deadline that could not be met would spin the event loop.
    #[test]
    fn a_report_that_cannot_be_tagged_is_dropped_once() {
        let mut pair = Pair::authenticated();
        let packet = pair.send(0);
        pair.deliver(0, &packet);
        // Past the source's certificate, whose key is then gone.
        pair.sink
            .auth_mut()
            .expect("auth")
            .set_time(at(1), wayfinder_auth::Clocked::At(2_000_000));
        assert!(drain(&mut pair.sink, 5_000).is_empty());
        assert_eq!(pair.sink.delivery_counters().reports_unsent, 1);
        assert!(drain(&mut pair.sink, 60_000).is_empty());
        assert_eq!(pair.sink.delivery_counters().reports_unsent, 1);
    }

    /// `source` holds a path to `mac(4)` through the relays `mac(2)`, the better
    /// one, and `mac(3)`. Nothing it sends is ever reported.
    struct TwoRelays {
        source: Router,
        /// What signs the destination's adverts, on an authenticated mesh.
        dest: Option<auth::OgmAuth>,
        seqno: u32,
    }

    impl TwoRelays {
        fn new(authenticated: bool) -> Self {
            let mut source = Router::with_capacities(mac(1));
            source.set_boot_epoch(EPOCH).expect("first epoch");
            source.set_link_features(0, track());
            let dest = authenticated.then(|| {
                let authority = Authority::from_seed(&[9; 32], 0xABCD);
                source.set_auth(member(&authority, 1, mac(1), 1_000_000));
                member(&authority, 4, mac(4), 1_000_000)
            });
            Self {
                source,
                dest,
                seqno: 0,
            }
        }

        /// The destination's next advert reaches the source through `relays`, in
        /// that order. The poorer one goes first: once the source has passed the
        /// number on, it may no longer move to an offer that is worse (design 47).
        fn advert(&mut self, now: u64, relays: &[u8]) {
            self.seqno += 1;
            let (mut ogm, mut len) = crate::auth::testutil::bare_ogm(mac(4), self.seqno);
            if let Some(dest) = &mut self.dest {
                len = dest.augment_ogm(0, &mut ogm, len).expect("room");
            }
            for &relay in relays {
                let (header, _) =
                    batman::wire::BatmanOgmPacket::mut_from_prefix(&mut ogm).expect("header");
                header.tq = if relay == 2 { 250 } else { 200 };
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&Mac::BROADCAST.0);
                bytes.extend_from_slice(&mac(relay).0);
                bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
                bytes.extend_from_slice(&ogm[..len]);
                let frame = LinkFrame::ref_from_bytes(&bytes).expect("link frame");
                if self.dest.is_some() {
                    self.source.batman.note_proven(at(now), mac(relay), 0);
                } else {
                    self.source.batman.note_exempt(mac(relay), 0);
                }
                let mut buf = [0u8; 1024];
                self.source
                    .handle_frame(at(now), 0, frame, &mut buf, &mut ());
            }
        }

        fn next_hop(&self, now: u64) -> Option<Mac> {
            self.source.batman.next_hop(at(now), mac(4))
        }

        /// Lose enough through the better relay for the alarm, at 15 s.
        fn lose_through_the_better_one(&mut self) {
            for second in 1..=15 {
                self.advert(second * 1_000, &[3, 2]);
                if second == 5 {
                    assert_eq!(self.next_hop(5_000), Some(mac(2)));
                    for _ in 0..16 {
                        send(&mut self.source, 5_000, mac(4)).expect("sent");
                    }
                }
            }
            drain(&mut self.source, 15_000);
        }
    }

    /// Design 71 §3. Staying silent until its path is gone does not clear a
    /// relay, because the ledger outlives the path.
    #[test]
    fn a_failing_hop_is_left_until_its_alarm_clears() {
        let mut mesh = TwoRelays::new(true);
        mesh.lose_through_the_better_one();
        assert_eq!(mesh.next_hop(15_000), Some(mac(3)));

        for second in 16..=40 {
            mesh.advert(second * 1_000, &[3]);
        }
        mesh.source.batman.purge_stale(at(40_000));
        let paths = |mesh: &TwoRelays| mesh.source.originator_table().next().unwrap().paths.len();
        assert_eq!(paths(&mesh), 1, "the relay's path is gone");
        mesh.advert(41_000, &[3, 2]);
        assert_eq!(paths(&mesh), 2);
        assert_eq!(mesh.next_hop(41_000), Some(mac(3)));

        for second in 42..=200 {
            mesh.advert(second * 1_000, &[3, 2]);
        }
        drain(&mut mesh.source, 200_000);
        assert_eq!(mesh.next_hop(200_000), Some(mac(2)), "the alarm has faded");
    }

    /// Anybody can forge a report on an open mesh, or keep one from arriving.
    #[test]
    fn an_open_mesh_does_not_route_by_delivery() {
        let mut mesh = TwoRelays::new(false);
        mesh.lose_through_the_better_one();
        let failing = mesh.source.sent_ledger.failing_hops(mac(4));
        assert_eq!(failing.collect::<Vec<_>>(), [mac(2)]);
        assert_eq!(mesh.next_hop(15_000), Some(mac(2)));
    }
}
