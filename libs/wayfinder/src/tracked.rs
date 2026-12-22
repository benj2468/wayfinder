//! Tracking this node's traffic end to end (design 46).

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::testutil::admit_each_other;
    use crate::auth::testutil::mac;
    use crate::auth::testutil::member;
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
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&router.self_ident().0);
        bytes.extend_from_slice(&from.0);
        bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        bytes.extend_from_slice(packet);
        let frame = LinkFrame::ref_from_bytes(&bytes).expect("link frame");
        let mut buf = [0u8; 256];
        let outcome = router.handle_frame(at(now), 0, frame, &mut buf, &mut ());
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
        assert_eq!(pair.source.delivery_counters(), &DeliveryCounters::default());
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
        assert_eq!(pair.source.delivery_counters(), &DeliveryCounters::default());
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
        assert_eq!(pair.source.next_delivery_after(at(0)), Some(at(5_000)));
        assert!(drain(&mut pair.source, 5_000).is_empty());
        let row = pair
            .source
            .delivery_by_first_hop(at(5_000))
            .next()
            .expect("row");
        assert_eq!((row.judged, row.delivered), (1, 0));
        assert_eq!(pair.source.next_delivery_after(at(5_000)), None);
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
        assert_eq!(pair.source.tracked_dest_occupancy(), (0, 2));
        assert_eq!(pair.sink.reporting_source_occupancy(), (0, 2));
        let packet = pair.send(1);
        let (hdr, _) = BatmanUnicastTrackedPacket::read_from_prefix(&packet).expect("header");
        assert_eq!(({ hdr.epoch }, { hdr.seqno }), (EPOCH.to_be(), 3u32.to_be()));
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
        assert_eq!(pair.sink.next_delivery_after(at(5_000)), None);
    }
}
