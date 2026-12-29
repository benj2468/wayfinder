use interfaces::engine::MeshRoutingEngine;
use interfaces::engine::RoutingAction;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanBroadcastPacket;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::BatmanUnicastPacket;
use crate::wire::ETH_P_BATMAN;

// Map a compact `u8` test identifier to a full MAC address, e.g. `mac(2)` ->
// `00:00:00:00:00:02`.  The engine is now concrete over [`Mac`], so the tests
// build node addresses through this helper instead of bare `u8` literals.
fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

// Helper to create a LinkFrame from raw bytes.  Ethernet-shaped layout:
// [dst][src][protocol big-endian][payload].
fn make_link_frame(src: u8, dst: u8, protocol: u16, payload: Vec<u8>) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(mac(dst).as_bytes());
    data.extend_from_slice(mac(src).as_bytes());
    data.extend_from_slice(&protocol.to_be_bytes());
    data.extend(payload);
    data
}

// Helper to parse a LinkFrame from bytes
fn parse_link_frame(data: &[u8]) -> &LinkFrame {
    LinkFrame::ref_from_prefix(data).unwrap().0
}

// Helper to create an OGM packet
fn make_ogm(orig: u8, seqno: u32, tq: u8, ttl: u8) -> Vec<u8> {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl,
        flags: 0,
        seqno: seqno.to_be(), // Network byte order
        orig: mac(orig),
        reserved: 0,
        tq,
        tvlv_len: 0,
    };
    ogm.as_bytes().to_vec()
}

// Helper to create a unicast packet
fn make_unicast(dest: u8, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    let unicast = BatmanUnicastPacket {
        packet_type: BatmanPacketType::Unicast.as_u8(),
        version: BATMAN_VERSION,
        ttl,
        dest: mac(dest),
    };
    data.extend_from_slice(unicast.as_bytes());
    data.extend_from_slice(payload);
    data
}

// Helper to create a broadcast packet wrapping an inner (e.g. ARP) frame.
// Wire layout: [BatmanBroadcastPacket header][inner payload ...].
fn make_broadcast(orig: u8, seqno: u32, ttl: u8, inner: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    let bcast = BatmanBroadcastPacket {
        packet_type: BatmanPacketType::Bcast.as_u8(),
        version: BATMAN_VERSION,
        ttl,
        seqno: seqno.to_be(), // Network byte order, like the OGM seqno
        orig: mac(orig),
    };
    data.extend_from_slice(bcast.as_bytes());
    data.extend_from_slice(inner);
    data
}

#[cfg(test)]
mod ogm_generation {
    use core::time::Duration;

    use super::*;

    #[test]
    fn test_generate_initial_ogm() {
        let mut tx_buf = [0u8; 1024];
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let ogm_bytes = engine
            .produce_periodic_broadcast(Duration::ZERO, &mut tx_buf)
            .unwrap();
        let (ogm, _) = BatmanOgmPacket::ref_from_prefix(ogm_bytes).unwrap();

        assert_eq!(ogm.packet_type, BatmanPacketType::Ogm.as_u8());
        assert_eq!(ogm.version, BATMAN_VERSION);
        assert_eq!(ogm.ttl, 50);
        assert_eq!(ogm.tq, 255); // Maximum quality at origin
        let seqno = ogm.seqno;
        assert_eq!(seqno, 1u32.to_be()); // First sequence number (in network byte order)
        assert_eq!(ogm.orig, mac(1));
    }

    #[test]
    fn test_sequence_number_increments() {
        let mut tx_buf = [0u8; 1024];
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Generate multiple OGMs
        for i in 1..=5 {
            let ogm_bytes = engine
                .produce_periodic_broadcast(Duration::ZERO, &mut tx_buf)
                .unwrap();
            let (ogm, _) = BatmanOgmPacket::ref_from_prefix(ogm_bytes).unwrap();
            let seqno = ogm.seqno;
            assert_eq!(seqno, (i as u32).to_be()); // Check in network byte order
        }
    }

    #[test]
    fn test_sequence_number_wraps() {
        let mut tx_buf = [0u8; 1024];
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.sequence_number = u32::MAX - 1;

        engine
            .produce_periodic_broadcast(Duration::ZERO, &mut tx_buf)
            .unwrap();
        let ogm_bytes = engine
            .produce_periodic_broadcast(Duration::ZERO, &mut tx_buf)
            .unwrap();
        let (ogm, _) = BatmanOgmPacket::ref_from_prefix(ogm_bytes).unwrap();
        let seqno = ogm.seqno;
        // Should wrap to 0
        assert_eq!(seqno, 0u32.to_be());
    }
}

#[cfg(test)]
mod ogm_processing {
    use super::*;

    #[test]
    fn test_self_ogm_loop_prevention() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive our own OGM
        let ogm_payload = make_ogm(1, 100, 255, 50);
        let frame_bytes = make_link_frame(1, 0xff, ETH_P_BATMAN, ogm_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        // Should be consumed (dropped) without creating route
        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(engine.originator_table.len(), 0);
    }

    /// **The only thing preventing an OGM ping-pong.** Re-seeing a sequence
    /// number this node has already forwarded must not re-flood it.
    ///
    /// The driver floods every interface, the ingress one included (see
    /// `driver_core::Egress::Auto`), so an echo comes straight back from every
    /// neighbour on a shared segment. The seqno gate tested here is the sole
    /// barrier to it going round again — there is no egress exclusion behind it.
    #[test]
    fn test_duplicate_ogm_seqno_not_reflooded() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_ogm(2, 100, 50, 255);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);

        // First sighting of (orig 2, seqno 100): re-flooded, with the TTL
        // decremented into the caller's scratchpad.
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );
        assert_eq!(
            reply.protocol, ETH_P_BATMAN,
            "the first sighting of a seqno is re-flooded"
        );

        // The same (orig, seqno) again — an echo of our own re-flood, or the
        // same OGM via another neighbour. Nothing may be written this time.
        let mut reply2_buffer = [0u8; 256];
        let mut reply2 = LinkFrameDataMut::from(&mut reply2_buffer[..]);
        let second = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply2,
            &mut (),
        );
        assert!(matches!(second, RoutingAction::Consumed));
        assert!(
            not_reflooded(&reply2),
            "a seqno already forwarded must not be re-flooded again"
        );

        // An older seqno is likewise not re-flooded, so a straggler arriving
        // late cannot restart the flood.
        let stale = make_link_frame(2, 0xff, ETH_P_BATMAN, make_ogm(2, 99, 50, 255));
        let mut reply3_buffer = [0u8; 256];
        let mut reply3 = LinkFrameDataMut::from(&mut reply3_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&stale),
            None,
            &mut reply3,
            &mut (),
        );
        assert!(
            not_reflooded(&reply3),
            "a stale seqno must not be re-flooded"
        );
    }

    #[test]
    fn test_new_originator_creation() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGM from node 2 via node 2 (direct neighbor)
        let ogm_payload = make_ogm(2, 1, 255, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(engine.originator_table.len(), 1);

        let record = &engine.originator_table[&mac(2)];
        assert_eq!(record.neighbor_ident, mac(2));
        assert_eq!(record.best_next_hop, Some(mac(2)));
        assert_eq!(record.last_seqno, 1);
        // TQ should be 255 - 10 = 245 after attenuation
        assert_eq!(record.max_tq, 245);
    }

    #[test]
    fn test_tq_attenuation() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGM with TQ 255
        let ogm_payload = make_ogm(2, 1, 255, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        // Should attenuate by 10
        assert_eq!(engine.originator_table[&mac(2)].max_tq, 245);
    }

    #[test]
    fn test_tq_saturation_at_zero() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGM with very low TQ
        let ogm_payload = make_ogm(2, 1, 5, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        // 5 - 10 should saturate to 0, not underflow
        assert_eq!(engine.originator_table[&mac(2)].max_tq, 0);
    }

    #[test]
    fn test_ogm_forwarding() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGM from node 3 via node 2
        let ogm_payload = make_ogm(3, 1, 245, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));

        // Check that reply buffer contains forwarded OGM
        assert_eq!(reply.dst, Mac::BROADCAST);
        assert_eq!(reply.protocol, ETH_P_BATMAN);

        // Parse the forwarded OGM
        let (forwarded_ogm, _) = BatmanOgmPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(forwarded_ogm.orig, mac(3)); // Original source unchanged
        assert_eq!(forwarded_ogm.ttl, 49); // Decremented from 50 to 49
        assert_eq!(forwarded_ogm.tq, 235); // Attenuated from 245 to 235
    }

    /// The originator signs both bytes (design 68 §3.2), so a relay that changed
    /// one would have its copy rejected.
    #[test]
    fn a_relayed_ogm_keeps_both_revocation_hash_bytes() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut ogm_payload = make_ogm(3, 1, 245, 50);
        ogm_payload[3] = 0x92;
        ogm_payload[14] = 0x34;
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm_payload);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(reply.protocol, ETH_P_BATMAN, "relayed");
        assert_eq!((reply.payload[3], reply.payload[14]), (0x92, 0x34));
    }

    /// A relay whose egress `reply` buffer is too small to hold even the fixed
    /// OGM header must skip the re-flood, not panic — same reasoning as the
    /// broadcast/unicast/mcast relay paths.
    #[test]
    fn test_ogm_reflood_skipped_when_reply_buffer_too_small() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let ogm_payload = make_ogm(3, 1, 245, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm_payload);
        let frame = parse_link_frame(&frame_bytes);

        // Smaller than size_of::<BatmanOgmPacket>(), so even the fixed header
        // doesn't fit.
        let mut reply_buffer = [0u8; 1];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // not forwarded
        assert_eq!(engine.relay_oversize_drops(), 1);
    }

    #[test]
    fn test_ogm_ttl_expiration() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGM with TTL = 1
        let ogm_payload = make_ogm(2, 1, 255, 1);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        // Should learn the route but NOT forward
        assert_eq!(engine.originator_table.len(), 1);
        // Reply should not have been populated for broadcast
        assert!(not_reflooded(&reply));
    }

    #[test]
    fn test_multiple_paths_to_originator() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGM from node 5 via node 2 (first path)
        let ogm1 = make_ogm(5, 1, 240, 50);
        let frame1 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm1);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame1),
            None,
            &mut reply,
            &mut (),
        );

        // Receive OGM from node 5 via node 3 (second path, better quality)
        let ogm2 = make_ogm(5, 2, 250, 50);
        let frame2 = make_link_frame(3, 0xff, ETH_P_BATMAN, ogm2);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame2),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(engine.originator_table.len(), 1);
        let record = &engine.originator_table[&mac(5)];

        // Should track both paths
        assert_eq!(record.paths.len(), 2);

        // Best next hop should be node 3 (higher TQ: 250-10=240 vs 240-10=230)
        assert_eq!(record.best_next_hop, Some(mac(3)));
        assert_eq!(record.max_tq, 240);
    }

    #[test]
    fn test_path_limit_per_originator() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Add 5 different paths (limit is 4)
        for neighbor in 2..=6 {
            let ogm = make_ogm(10, neighbor as u32, 200, 50);
            let frame = make_link_frame(neighbor, 0xff, ETH_P_BATMAN, ogm);
            let mut reply_buffer = [0u8; 256];
            let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
            engine.handle_rx(
                core::time::Duration::ZERO,
                parse_link_frame(&frame),
                None,
                &mut reply,
                &mut (),
            );
        }

        let record = &engine.originator_table[&mac(10)];
        // Should only track 4 paths (the limit)
        assert_eq!(record.paths.len(), 4);
    }

    #[test]
    fn test_sequence_number_update() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive initial OGM
        let ogm1 = make_ogm(2, 100, 255, 50);
        let frame1 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm1);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame1),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(engine.originator_table[&mac(2)].last_seqno, 100);

        // Receive newer OGM
        let ogm2 = make_ogm(2, 105, 255, 50);
        let frame2 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm2);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame2),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(engine.originator_table[&mac(2)].last_seqno, 105);
    }

    #[test]
    fn test_old_sequence_number_ignored() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive initial OGM with seqno 100
        let ogm1 = make_ogm(2, 100, 255, 50);
        let frame1 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm1);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame1),
            None,
            &mut reply,
            &mut (),
        );

        let initial_tq = engine.originator_table[&mac(2)].max_tq;

        // Receive older OGM with seqno 95 and different TQ
        let ogm2 = make_ogm(2, 95, 200, 50);
        let frame2 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm2);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame2),
            None,
            &mut reply,
            &mut (),
        );

        // Sequence number and TQ should not change
        assert_eq!(engine.originator_table[&mac(2)].last_seqno, 100);
        assert_eq!(engine.originator_table[&mac(2)].max_tq, initial_tq);
    }

    #[test]
    fn test_full_table_evicts_least_recently_heard() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));

        // Fill the table to capacity (4 originators), each first heard at a
        // distinct, increasing time so they have a clear staleness order.
        for (i, orig) in (10..14).enumerate() {
            let ogm = make_ogm(orig, 1, 255, 50);
            let frame = make_link_frame(orig, 0xff, ETH_P_BATMAN, ogm);
            let mut reply_buffer = [0u8; 256];
            let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
            engine.handle_rx(
                core::time::Duration::from_secs(i as u64),
                parse_link_frame(&frame),
                None,
                &mut reply,
                &mut (),
            );
        }
        assert_eq!(engine.originator_table.len(), 4);

        // A newly heard originator must be admitted, evicting the
        // least-recently-refreshed entry (originator 10, heard at t=0) rather
        // than being dropped.
        let ogm = make_ogm(20, 1, 255, 50);
        let frame = make_link_frame(20, 0xff, ETH_P_BATMAN, ogm);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::from_secs(100),
            parse_link_frame(&frame),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(engine.originator_table.len(), 4);
        assert!(
            engine.originator_table.contains_key(&mac(20)),
            "the newly heard originator must be admitted"
        );
        assert!(
            !engine.originator_table.contains_key(&mac(10)),
            "the least-recently-heard originator must be evicted"
        );
        // The other three are untouched.
        for orig in 11..14 {
            assert!(engine.originator_table.contains_key(&mac(orig)));
        }
    }
}

#[cfg(test)]
mod unicast_forwarding {
    use super::*;

    #[test]
    fn test_unicast_local_delivery() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive unicast packet destined for us
        let unicast_payload = make_unicast(1, 10, b"Hello");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, unicast_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::DeliverLocal));
    }

    #[test]
    fn test_unicast_ttl_expiration() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Add a route to node 5 via node 2
        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut reply,
            &mut (),
        );

        // Receive unicast with TTL=1 (should expire)
        let unicast_payload = make_unicast(5, 1, b"data");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, unicast_payload);
        let frame = parse_link_frame(&frame_bytes);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        // Should be consumed (dropped) due to TTL
        assert!(matches!(action, RoutingAction::Consumed));
    }

    #[test]
    fn test_unicast_forwarding_with_ttl_decrement() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Add a route to node 5 via node 2
        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut reply,
            &mut (),
        );

        // Receive unicast packet destined for node 5
        let unicast_payload = make_unicast(5, 10, b"payload");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, unicast_payload);
        let frame = parse_link_frame(&frame_bytes);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));

        // Check reply buffer
        assert_eq!(reply.dst, mac(2)); // Should forward to node 2
        assert_eq!(reply.protocol, ETH_P_BATMAN);

        // Parse the forwarded unicast header
        let (forwarded_unicast, _) = BatmanUnicastPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(forwarded_unicast.dest, mac(5)); // Destination unchanged
        assert_eq!(forwarded_unicast.ttl, 9); // TTL decremented from 10 to 9
    }

    /// A relay whose egress `reply` buffer is too small for the relayed
    /// header + inner payload must drop the packet, not panic on the
    /// `copy_from_slice` length mismatch.
    #[test]
    fn test_unicast_relay_skipped_when_reply_buffer_too_small() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Add a route to node 5 via node 2.
        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut big_buf = [0u8; 256];
        let mut warmup_reply = LinkFrameDataMut::from(&mut big_buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut warmup_reply,
            &mut (),
        );

        // Receive a unicast for node 5 with a non-empty inner payload, but give
        // the relay only enough room for the header.
        let unicast_payload = make_unicast(5, 10, b"payload");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, unicast_payload);
        let frame = parse_link_frame(&frame_bytes);

        let header_size = core::mem::size_of::<BatmanUnicastPacket>();
        let mut reply_buffer = vec![0u8; header_size];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // not forwarded
        assert_eq!(engine.relay_oversize_drops(), 1);
    }

    #[test]
    fn test_unicast_unknown_destination() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive unicast for unknown destination
        let unicast_payload = make_unicast(99, 10, b"data");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, unicast_payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        // Should be consumed (dropped) - no route known
        assert!(matches!(action, RoutingAction::Consumed));
    }
}

/// Design 46's four packet types on a relay, which holds no state for them and
/// may be a board built with none of the ledger code.
#[cfg(test)]
mod delivery_packets {
    use super::*;

    /// Each type with the length of its header.
    const TYPES: [(BatmanPacketType, usize); 4] = [
        (BatmanPacketType::UnicastTracked, 31),
        (BatmanPacketType::UnicastTrackedOpen, 23),
        (BatmanPacketType::DeliveryReport, 47),
        (BatmanPacketType::DeliveryReportOpen, 31),
    ];

    /// A packet of `ty` for `dest`, `len` bytes long, with every byte past the
    /// destination distinct so a relay that disturbs one is caught.
    fn packet(ty: BatmanPacketType, dest: u8, ttl: u8, len: usize) -> Vec<u8> {
        let mut out = vec![ty.as_u8(), crate::wire::BATMAN_VERSION, ttl];
        out.extend_from_slice(mac(dest).as_bytes());
        out.extend((out.len()..len).map(|i| i as u8));
        out.truncate(len);
        out
    }

    /// An engine at node 1 with a route to node 5 through node 2.
    fn relay() -> BatmanEngine<8> {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, make_ogm(5, 1, 255, 50));
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&ogm),
            None,
            &mut reply,
            &mut (),
        );
        engine
    }

    /// Hand `payload` to `engine`, returning its verdict and what it relayed:
    /// the next hop and the bytes, or `None`.
    fn rx(
        engine: &mut BatmanEngine<8>,
        payload: Vec<u8>,
    ) -> (RoutingAction, Option<(Mac, Vec<u8>)>) {
        let len = payload.len();
        let frame = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame),
            None,
            &mut reply,
            &mut (),
        );
        let relayed = (reply.protocol != 0).then(|| (reply.dst, reply.payload[..len].to_vec()));
        (action, relayed)
    }

    /// Test 1: a relay spends one hop and changes nothing else.
    #[test]
    fn a_relay_changes_only_the_ttl() {
        for (ty, header) in TYPES {
            let sent = packet(ty, 5, 10, header + 20);
            let (action, relayed) = rx(&mut relay(), sent.clone());
            assert!(matches!(action, RoutingAction::Consumed), "{ty:?}");

            let mut want = sent;
            want[2] = 9;
            assert_eq!(relayed, Some((mac(2), want)), "{ty:?}");
        }
    }

    /// The hop limit stops a packet caught in a loop.
    #[test]
    fn an_expired_packet_is_dropped() {
        for (ty, header) in TYPES {
            let (action, relayed) = rx(&mut relay(), packet(ty, 5, 1, header));
            assert!(matches!(action, RoutingAction::Consumed), "{ty:?}");
            assert_eq!(relayed, None, "{ty:?}");
        }
    }

    /// The destination's engine hands the packet up and relays nothing.
    #[test]
    fn a_packet_for_this_node_is_delivered() {
        for (ty, header) in TYPES {
            let (action, relayed) = rx(&mut relay(), packet(ty, 1, 10, header));
            assert!(matches!(action, RoutingAction::DeliverLocal), "{ty:?}");
            assert_eq!(relayed, None, "{ty:?}");
        }
    }

    /// Test 1: every length short of the full header is dropped, at the
    /// destination and at a relay, without a panic.
    #[test]
    fn a_truncated_header_is_dropped() {
        for (ty, header) in TYPES {
            for len in 2..header {
                for dest in [1, 5] {
                    let (action, relayed) = rx(&mut relay(), packet(ty, dest, 10, len));
                    assert!(
                        matches!(action, RoutingAction::Consumed),
                        "{ty:?} at {len} bytes"
                    );
                    assert_eq!(relayed, None, "{ty:?} at {len} bytes");
                }
            }
        }
    }
}

#[cfg(test)]
mod routing_lookup {
    use super::*;

    #[test]
    fn test_lookup_route_exists() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Add a route to node 5 via node 2
        let ogm = make_ogm(5, 1, 255, 50);
        let frame = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame),
            None,
            &mut reply,
            &mut (),
        );

        let next_hop = engine.lookup_route(mac(5));
        assert_eq!(next_hop, Some(mac(2)));
    }

    #[test]
    fn test_lookup_route_not_exists() {
        let engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let next_hop = engine.lookup_route(mac(99));
        assert_eq!(next_hop, None);
    }

    #[test]
    fn test_lookup_route_updates_with_better_path() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Add route to node 5 via node 2 (TQ=200)
        let ogm1 = make_ogm(5, 1, 200, 50);
        let frame1 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm1);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame1),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(engine.lookup_route(mac(5)), Some(mac(2)));

        // Add better route to node 5 via node 3 (TQ=250)
        let ogm2 = make_ogm(5, 2, 250, 50);
        let frame2 = make_link_frame(3, 0xff, ETH_P_BATMAN, ogm2);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame2),
            None,
            &mut reply,
            &mut (),
        );

        // Should now route via node 3
        assert_eq!(engine.lookup_route(mac(5)), Some(mac(3)));
    }
}

#[cfg(test)]
mod protocol_filtering {
    use super::*;

    #[test]
    fn test_wrong_protocol_ignored() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Send packet with wrong protocol number
        let frame_bytes = make_link_frame(2, 1, 0x0800, vec![1, 2, 3, 4]);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(engine.originator_table.len(), 0);
    }

    #[test]
    fn test_empty_payload_ignored() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Send BATMAN packet with empty payload
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, vec![]);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
    }

    #[test]
    fn test_unknown_batman_packet_type() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Send packet with unknown BATMAN packet type destined for node 5 (not us)
        let frame_bytes = make_link_frame(2, 5, ETH_P_BATMAN, vec![0x99, 1, 2, 3]);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
    }

    #[test]
    fn test_malformed_ogm_ignored() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Send truncated OGM packet
        let frame_bytes = make_link_frame(
            2,
            0xff,
            ETH_P_BATMAN,
            vec![BatmanPacketType::Ogm.as_u8(), 5, 50],
        );
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(engine.originator_table.len(), 0);
    }
}

#[cfg(test)]
mod edge_cases {
    use super::*;

    #[test]
    fn test_rapid_sequence_number_changes() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Rapidly changing sequence numbers
        for seqno in [1, 100, 50, 200, 75, 300] {
            let ogm = make_ogm(2, seqno, 255, 50);
            let frame = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
            let mut reply_buffer = [0u8; 256];
            let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
            engine.handle_rx(
                core::time::Duration::ZERO,
                parse_link_frame(&frame),
                None,
                &mut reply,
                &mut (),
            );
        }

        // Should have the highest sequence number
        assert_eq!(engine.originator_table[&mac(2)].last_seqno, 300);
    }

    #[test]
    fn test_same_originator_different_paths_simultaneous() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGMs from same originator via different neighbors in quick succession
        let neighbors = [2, 3, 4, 5];
        for (i, &neighbor) in neighbors.iter().enumerate() {
            let tq = 255 - (i as u8 * 10); // Different qualities
            let ogm = make_ogm(10, 1, tq, 50);
            let frame = make_link_frame(neighbor, 0xff, ETH_P_BATMAN, ogm);
            let mut reply_buffer = [0u8; 256];
            let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
            engine.handle_rx(
                core::time::Duration::ZERO,
                parse_link_frame(&frame),
                None,
                &mut reply,
                &mut (),
            );
        }

        assert_eq!(engine.originator_table.len(), 1);
        assert_eq!(engine.originator_table[&mac(10)].paths.len(), 4);
        // Best path should be via neighbor 2 (highest TQ)
        assert_eq!(
            engine.originator_table[&mac(10)].best_next_hop,
            Some(mac(2))
        );
    }

    #[test]
    fn test_zero_ttl_not_forwarded() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Receive OGM with TTL=0 (shouldn't happen in practice, but test boundary)
        let ogm = make_ogm(2, 1, 255, 0);
        let frame = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame),
            None,
            &mut reply,
            &mut (),
        );

        // Should learn but not forward
        assert_eq!(engine.originator_table.len(), 1);
        assert!(not_reflooded(&reply));
    }

    #[test]
    fn test_path_metric_updates_on_same_neighbor() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // First OGM from originator 5 via neighbor 2
        let ogm1 = make_ogm(5, 1, 200, 50);
        let frame1 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm1);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame1),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(engine.originator_table[&mac(5)].paths[0].last_tq, 190);

        // Second OGM from same originator via same neighbor with different TQ
        let ogm2 = make_ogm(5, 2, 250, 50);
        let frame2 = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm2);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame2),
            None,
            &mut reply,
            &mut (),
        );

        // Path metric should be updated
        assert_eq!(engine.originator_table[&mac(5)].paths[0].last_tq, 240);
        assert_eq!(engine.originator_table[&mac(5)].paths.len(), 1); // Still just one path
    }
}

#[cfg(test)]
mod broadcast_processing {
    use super::*;

    // Stand-in for an encapsulated broadcast Ethernet frame (e.g. an ARP
    // request) that a broadcast packet floods across the mesh.
    const INNER: &[u8] = &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03];

    /// A fresh broadcast from a neighbour, with TTL to spare, must be BOTH
    /// delivered to the local node (so its TAP sees the ARP) AND re-flooded
    /// with a decremented TTL.  The re-flood is written into the `reply`
    /// scratchpad exactly like OGM forwarding, and the inner frame is
    /// preserved verbatim so the next hop can deliver it too.
    #[test]
    fn test_broadcast_deliver_and_reflood() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Broadcast originated by node 2, relayed to us directly by node 2.
        let payload = make_broadcast(2, 100, 50, INNER);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        // Deliver to the local TAP *and* keep the flood going to neighbours.
        // The forward destination is the broadcast address.
        assert!(matches!(
            action,
            RoutingAction::DeliverLocalAndForward(dst) if dst == Mac::BROADCAST
        ));

        // The re-flood lives in the reply scratchpad, addressed to broadcast.
        assert_eq!(reply.dst, Mac::BROADCAST);
        assert_eq!(reply.protocol, ETH_P_BATMAN);

        let (out, rest) = BatmanBroadcastPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(out.packet_type, BatmanPacketType::Bcast.as_u8());
        assert_eq!(out.orig, mac(2)); // originator unchanged through the relay
        let seqno = out.seqno;
        assert_eq!(seqno, 100u32.to_be()); // seqno unchanged
        assert_eq!(out.ttl, 49); // decremented from 50
        // Inner frame preserved verbatim (reply buffer is over-sized, so only
        // the leading INNER.len() bytes are meaningful).
        assert_eq!(&rest[..INNER.len()], INNER);
    }

    /// A relay whose egress `reply` buffer is too small for the re-flooded
    /// header + inner frame (e.g. a large frame received on a big-MTU link but
    /// relayed toward a small-MTU one) must drop the re-flood, not panic. Local
    /// delivery is unaffected since it reads the original `frame`, not `reply`.
    #[test]
    fn test_broadcast_reflood_skipped_when_reply_buffer_too_small() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_broadcast(2, 100, 50, INNER);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);
        let frame = parse_link_frame(&frame_bytes);

        // Room for the fixed header only; no room for INNER.
        let header_size = core::mem::size_of::<BatmanBroadcastPacket>();
        let mut reply_buffer = vec![0u8; header_size];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(
            action,
            RoutingAction::DeliverLocalAndForward(dst) if dst == Mac::BROADCAST
        ));
        // Not re-flooded: the caller only forwards `reply` when protocol != 0.
        assert_eq!(reply.protocol, 0);
        assert_eq!(engine.relay_oversize_drops(), 1);
    }

    /// A node must never act on its own re-flooded broadcast looping back.
    #[test]
    fn test_own_broadcast_dropped() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_broadcast(1, 100, 50, INNER); // orig == self_ident
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // nothing re-flooded
    }

    /// Re-seeing the same (orig, seqno) must be dropped so a broadcast cannot
    /// circulate forever around a cyclic mesh.
    #[test]
    fn test_duplicate_broadcast_dropped() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_broadcast(2, 100, 50, INNER);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);

        // First sighting: delivered locally and re-flooded.
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        let first = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );
        assert!(matches!(first, RoutingAction::DeliverLocalAndForward(_)));

        // Same (orig, seqno) seen again (e.g. arriving via a different
        // neighbour): dropped, and crucially not re-flooded a second time.
        let mut reply2_buffer = [0u8; 256];
        let mut reply2 = LinkFrameDataMut::from(&mut reply2_buffer[..]);
        let second = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply2,
            &mut (),
        );
        assert!(matches!(second, RoutingAction::Consumed));
        assert_eq!(reply2.protocol, 0);
    }

    /// When TTL has run out the broadcast is still delivered to the local node
    /// but is NOT re-flooded — mirroring OGM TTL expiry.
    #[test]
    fn test_broadcast_ttl_expiry_delivers_without_reflood() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_broadcast(2, 100, 1, INNER); // ttl == 1, cannot forward
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::DeliverLocal));
        assert_eq!(reply.protocol, 0); // not re-flooded
    }
}

#[cfg(test)]
mod ogm_tvlv {
    //! The OGM now matches batman-adv's `batadv_ogm_packet` layout and can
    //! carry a variable-length TVLV (Type-Version-Length-Value) tail after the
    //! fixed header, used to piggyback membership announcements onto OGMs.  The
    //! header's `tvlv_len` field (big-endian) gives the tail length in bytes.

    use super::*;
    use crate::wire::BatmanTvlvHdr;

    /// Build one TVLV record: `[type][version][len: be16][value ...]`.
    fn tvlv_record(tvlv_type: u8, value: &[u8]) -> Vec<u8> {
        let hdr = BatmanTvlvHdr {
            tvlv_type,
            version: 1,
            len: (value.len() as u16).to_be(),
        };
        let mut v = hdr.as_bytes().to_vec();
        v.extend_from_slice(value);
        v
    }

    /// An OGM carrying a TVLV tail must round-trip: the fixed header parses
    /// off the front (advertising the tail length via `tvlv_len`), and the
    /// TVLV record parses out of the tail intact.
    #[test]
    fn ogm_round_trips_with_tvlv_tail() {
        let value = [0xaa, 0xbb, 0xcc];
        let tvlv = tvlv_record(0x05, &value);

        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 1u32.to_be(),
            orig: mac(2),
            reserved: 0,
            tq: 255,
            tvlv_len: (tvlv.len() as u16).to_be(),
        };
        let mut bytes = ogm.as_bytes().to_vec();
        bytes.extend_from_slice(&tvlv);

        let (parsed, tail) = BatmanOgmPacket::ref_from_prefix(&bytes).unwrap();
        assert_eq!(u16::from_be(parsed.tvlv_len) as usize, tvlv.len());
        assert_eq!(&tail[..tvlv.len()], &tvlv[..]);

        let (thdr, val) = BatmanTvlvHdr::ref_from_prefix(tail).unwrap();
        assert_eq!(thdr.tvlv_type, 0x05);
        assert_eq!(u16::from_be(thdr.len) as usize, value.len());
        assert_eq!(&val[..value.len()], &value);
    }

    /// When an intermediate node re-floods an OGM, it must preserve the TVLV
    /// tail verbatim (so membership announcements propagate) while still
    /// decrementing TTL and attenuating TQ.
    ///
    /// "Verbatim" means every record the originator sent survives unchanged
    /// and in order — a relay may not alter what the originator said. The
    /// relay does append one record of its *own*,
    /// [`TvlvType::PrevSender`](crate::wire::TvlvType::PrevSender), naming the
    /// neighbour it heard the OGM from; that is the only permitted difference,
    /// and it is what lets that neighbour recognise its own re-flood coming
    /// back rather than learning it as a path that does not exist.
    #[test]
    fn forwarded_ogm_preserves_tvlv_tail() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let value = [0x11, 0x22];
        let tvlv = tvlv_record(0x05, &value);

        // OGM originated by node 3, relayed to us by node 2, TTL to spare.
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 1u32.to_be(),
            orig: mac(3),
            reserved: 0,
            tq: 245,
            tvlv_len: (tvlv.len() as u16).to_be(),
        };
        let mut payload = ogm.as_bytes().to_vec();
        payload.extend_from_slice(&tvlv);

        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());
        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.dst, Mac::BROADCAST);

        let (fwd, tail) = BatmanOgmPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(fwd.orig, mac(3)); // originator unchanged
        assert_eq!(fwd.ttl, 49); // decremented
        assert_eq!(
            u16::from_be(fwd.tvlv_len) as usize,
            tvlv.len() + crate::wire::PREV_SENDER_RECORD_LEN,
            "tvlv_len must survive forwarding, grown by the relay's own stamp"
        );
        assert_eq!(
            &tail[..tvlv.len()],
            &tvlv[..],
            "the originator's records must be preserved, unchanged and in order"
        );
        assert_eq!(
            crate::wire::prev_sender(&tail[..tvlv.len() + crate::wire::PREV_SENDER_RECORD_LEN]),
            Some(mac(2)),
            "and the relay names the neighbour it heard this from"
        );
    }
}

#[cfg(test)]
mod mcast_membership {
    //! Multicast group memberships are distributed across the mesh by
    //! piggybacking them on OGMs as a [`TvlvType::Mcast`] TVLV.  A node
    //! announces the groups its local host listens to, and learns which
    //! originators want which groups from the OGMs it receives.

    use core::time::Duration;

    use super::*;
    use crate::wire::BatmanTvlvHdr;
    use crate::wire::TvlvType;

    /// A multicast group MAC (`01:00:5e:00:00:NN`, IPv4-multicast style).
    fn group(n: u8) -> Mac {
        Mac([0x01, 0x00, 0x5e, 0x00, 0x00, n])
    }

    /// Build a multicast TVLV record: header + the listed group MACs as value.
    fn mcast_tvlv(groups: &[Mac]) -> Vec<u8> {
        let mut value = Vec::new();
        for g in groups {
            value.extend_from_slice(g.as_bytes());
        }
        let hdr = BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: (value.len() as u16).to_be(),
        };
        let mut v = hdr.as_bytes().to_vec();
        v.extend_from_slice(&value);
        v
    }

    /// Build a received OGM wire frame from `orig` carrying a multicast TVLV
    /// announcing `groups`.
    fn ogm_with_groups(orig: u8, seqno: u32, groups: &[Mac]) -> Vec<u8> {
        let tvlv = mcast_tvlv(groups);
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(orig),
            reserved: 0,
            tq: 255,
            tvlv_len: (tvlv.len() as u16).to_be(),
        };
        let mut payload = ogm.as_bytes().to_vec();
        payload.extend_from_slice(&tvlv);
        make_link_frame(orig, 0xff, ETH_P_BATMAN, payload)
    }

    /// Scan a TVLV tail and return the multicast TVLV's value bytes, if present.
    fn mcast_value(tail: &[u8]) -> Option<Vec<u8>> {
        let mut off = 0;
        while off + 4 <= tail.len() {
            let (hdr, _) = BatmanTvlvHdr::ref_from_prefix(&tail[off..]).ok()?;
            let len = u16::from_be(hdr.len) as usize;
            let vstart = off + 4;
            if hdr.tvlv_type == TvlvType::Mcast.as_u8() {
                return tail.get(vstart..vstart + len).map(|s| s.to_vec());
            }
            off = vstart + len;
        }
        None
    }

    /// A node's local multicast memberships are announced in the OGMs it
    /// produces, as a multicast TVLV listing the group MACs.
    #[test]
    fn local_memberships_are_announced_in_ogm() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.set_local_mcast_groups(core::time::Duration::ZERO, &[group(0x2a), group(0x2b)]);

        let mut tx = [0u8; 256];
        let bytes = engine
            .produce_periodic_broadcast(Duration::ZERO, &mut tx)
            .unwrap();
        let (_ogm, tail) = BatmanOgmPacket::ref_from_prefix(bytes).unwrap();

        let value = mcast_value(tail).expect("OGM must carry a multicast TVLV");
        assert_eq!(value.len(), 12, "two group MACs = 12 bytes");
        assert_eq!(&value[0..6], group(0x2a).as_bytes());
        assert_eq!(&value[6..12], group(0x2b).as_bytes());
    }

    /// An OGM with no local memberships carries no multicast TVLV.
    #[test]
    fn no_memberships_means_no_mcast_tvlv() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut tx = [0u8; 256];
        let bytes = engine
            .produce_periodic_broadcast(Duration::ZERO, &mut tx)
            .unwrap();
        let (ogm, tail) = BatmanOgmPacket::ref_from_prefix(bytes).unwrap();
        assert_eq!(u16::from_be(ogm.tvlv_len), 0);
        assert!(mcast_value(tail).is_none());
    }

    /// Receiving an OGM with a multicast TVLV records the originator as a
    /// listener for each announced group; a later OGM announcing fewer groups
    /// prunes the memberships it dropped.
    #[test]
    fn received_memberships_are_tracked_and_pruned() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let (g1, g2) = (group(1), group(2));

        // Node 5 announces interest in g1 and g2.
        let frame_bytes = ogm_with_groups(5, 1, &[g1, g2]);
        let frame = parse_link_frame(&frame_bytes);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(engine.mcast_listeners(g1).any(|m| m == mac(5)));
        assert!(engine.mcast_listeners(g2).any(|m| m == mac(5)));

        // A newer OGM from node 5 announcing only g1 must prune g2.
        let frame_bytes = ogm_with_groups(5, 2, &[g1]);
        let frame = parse_link_frame(&frame_bytes);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(engine.mcast_listeners(g1).any(|m| m == mac(5)));
        assert!(
            !engine.mcast_listeners(g2).any(|m| m == mac(5)),
            "g2 membership should have been pruned"
        );
    }

    /// An OGM that says it left its groups out changes nothing, and is passed on
    /// still saying so. The next one without the mark prunes again.
    #[test]
    fn groups_left_out_of_an_ogm_are_kept() {
        const LINK_HDR: usize = 14;
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut hear = |seqno, groups: &[Mac], version| {
            let mut bytes = ogm_with_groups(5, seqno, groups);
            let sig = BatmanTvlvHdr {
                tvlv_type: TvlvType::OgmSig.as_u8(),
                version: 1,
                len: 0,
            };
            bytes.extend_from_slice(sig.as_bytes());
            let ogm = &mut bytes[LINK_HDR..];
            let (hdr, tail) = BatmanOgmPacket::mut_from_prefix(ogm).unwrap();
            hdr.tvlv_len = (tail.len() as u16).to_be();
            if version == crate::wire::OGM_SIG_GROUPS_LEFT_OUT {
                let len = crate::wire::leave_groups_out(ogm).unwrap();
                bytes.truncate(LINK_HDR + len);
            }
            let mut buf = [0u8; 256];
            let mut reply = LinkFrameDataMut::from(&mut buf[..]);
            let frame = parse_link_frame(&bytes);
            engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());
            let passed_on = crate::wire::groups_left_out(&buf);
            (engine.mcast_listeners(group(1)).count(), passed_on)
        };
        let left_out = crate::wire::OGM_SIG_GROUPS_LEFT_OUT;
        assert_eq!(hear(1, &[group(1)], 1), (1, false));
        assert_eq!(hear(2, &[group(1)], left_out), (1, true));
        assert_eq!(hear(3, &[group(2)], 1), (0, false));
    }
}

#[cfg(test)]
mod mcast_packet {
    //! Multi-destination multicast (design 17): one `Mcast` frame names an
    //! explicit list of listeners, and each hop delivers to itself if named,
    //! removes itself, splits the rest by next hop, and emits one frame per
    //! group. Batching changes the packing, never the route.

    use super::*;
    use crate::MAX_MCAST_DESTS;
    use crate::wire::McastAuthForm;
    use crate::wire::McastPacketView;
    use crate::wire::write_mcast;
    use interfaces::engine::FrameSink;
    use interfaces::frame::LinkFrameData;

    /// A frame sink that records what the engine emitted, with an optional
    /// capacity so the overflow path can be exercised.
    struct CollectSink {
        frames: Vec<(Mac, Vec<u8>)>,
        cap: Option<usize>,
    }

    impl CollectSink {
        fn new() -> Self {
            Self {
                frames: Vec::new(),
                cap: None,
            }
        }

        fn bounded(cap: usize) -> Self {
            Self {
                frames: Vec::new(),
                cap: Some(cap),
            }
        }

        /// The destination lists emitted, one per frame, paired with the next
        /// hop each was addressed to.
        fn groups(&self) -> Vec<(Mac, Vec<Mac>)> {
            self.frames
                .iter()
                .map(|(dst, payload)| {
                    let view = McastPacketView::parse(payload).expect("emitted a parseable frame");
                    (*dst, view.dests.to_vec())
                })
                .collect()
        }
    }

    impl FrameSink for CollectSink {
        fn push(&mut self, frame: LinkFrameData<'_>) -> bool {
            if self.cap.is_some_and(|c| self.frames.len() >= c) {
                return false;
            }
            self.frames.push((frame.dst, frame.payload.to_vec()));
            true
        }
    }

    /// Build an `Mcast` frame naming `dests`.
    fn make_mcast(dests: &[Mac], ttl: u8, payload: &[u8]) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let n = write_mcast(ttl, McastAuthForm::Tag, dests, payload, &mut buf).expect("fits");
        buf[..n].to_vec()
    }

    /// Teach `engine` a route to each of `dests` via `via`.
    fn learn_route<const N: usize>(engine: &mut BatmanEngine<N>, via: u8, dests: &[u8]) {
        for (i, d) in dests.iter().enumerate() {
            let ogm = make_ogm(*d, i as u32 + 1, 255, 50);
            let frame = make_link_frame(via, 0xff, ETH_P_BATMAN, ogm);
            let mut buf = [0u8; 256];
            let mut reply = LinkFrameDataMut::from(&mut buf[..]);
            engine.handle_rx(
                core::time::Duration::ZERO,
                parse_link_frame(&frame),
                None,
                &mut reply,
                &mut (),
            );
        }
    }

    fn deliver<const N: usize>(
        engine: &mut BatmanEngine<N>,
        from: u8,
        payload: Vec<u8>,
    ) -> (RoutingAction, CollectSink) {
        let frame_bytes = make_link_frame(from, 1, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 512];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let mut sink = CollectSink::new();
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut sink,
        );
        (action, sink)
    }

    /// A frame naming this node is delivered up, exactly as the single-`dest`
    /// shape was.
    #[test]
    fn mcast_naming_self_delivers_local() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let (action, sink) = deliver(&mut engine, 2, make_mcast(&[mac(1)], 10, b"payload"));

        assert!(matches!(action, RoutingAction::DeliverLocal));
        assert!(
            sink.frames.is_empty(),
            "the list held only us, so there is nothing left to forward"
        );
    }

    /// **The §1 win.** Three listeners behind one next hop travel in one frame
    /// carrying all three, not three frames carrying one each.
    #[test]
    fn destinations_sharing_a_next_hop_travel_in_one_frame() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4, 5, 6]);

        let (action, sink) = deliver(
            &mut engine,
            3,
            make_mcast(&[mac(4), mac(5), mac(6)], 10, b"group data"),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        let groups = sink.groups();
        assert_eq!(groups.len(), 1, "one next hop is one frame");
        assert_eq!(groups[0].0, mac(2), "addressed to the shared next hop");
        assert_eq!(groups[0].1, vec![mac(4), mac(5), mac(6)]);
    }

    /// The other extreme: every destination behind a different next hop is a
    /// full split, one frame each, and no merging.
    #[test]
    fn destinations_with_different_next_hops_split() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4]);
        learn_route(&mut engine, 3, &[5]);

        let (_, sink) = deliver(&mut engine, 9, make_mcast(&[mac(4), mac(5)], 10, b"d"));

        let mut groups = sink.groups();
        groups.sort_by_key(|(dst, _)| dst.0);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0], (mac(2), vec![mac(4)]));
        assert_eq!(groups[1], (mac(3), vec![mac(5)]));
    }

    /// A hop that is itself a listener delivers *and* forwards the rest —
    /// having removed itself, so nothing is ever sent back at it.
    #[test]
    fn a_listening_hop_delivers_and_forwards_the_remainder() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4, 5]);

        let (action, sink) = deliver(
            &mut engine,
            3,
            make_mcast(&[mac(1), mac(4), mac(5)], 10, b"d"),
        );

        assert!(matches!(action, RoutingAction::DeliverLocal));
        let groups = sink.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[0].1,
            vec![mac(4), mac(5)],
            "we removed ourselves from the list we forwarded"
        );
    }

    /// The TTL decrements per hop — a loop backstop, nothing more.
    #[test]
    fn forwarding_decrements_the_ttl() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4]);

        let (_, sink) = deliver(&mut engine, 3, make_mcast(&[mac(4)], 10, b"d"));

        let view = McastPacketView::parse(&sink.frames[0].1).unwrap();
        assert_eq!(view.header.ttl, 9);
        assert_eq!(view.inner, b"d");
    }

    /// A destination with no route is dropped from the list and counted; the
    /// rest of the list is still forwarded. This is the quiet failure of the
    /// whole scheme, so it must be both survivable and visible.
    #[test]
    fn an_unroutable_destination_is_counted_and_the_rest_forwarded() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4]);

        let (_, sink) = deliver(&mut engine, 3, make_mcast(&[mac(4), mac(9)], 10, b"d"));

        let groups = sink.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].1, vec![mac(4)], "mac(9) had no route");
        assert_eq!(engine.mcast_unroutable_dests(), 1);
    }

    /// An exhausted TTL stops the forward but not the local delivery — the
    /// frame did reach a node it names.
    #[test]
    fn an_exhausted_ttl_still_delivers_but_does_not_forward() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4]);

        let (action, sink) = deliver(&mut engine, 3, make_mcast(&[mac(1), mac(4)], 1, b"d"));

        assert!(matches!(action, RoutingAction::DeliverLocal));
        assert!(sink.frames.is_empty(), "ttl 1 forwards nothing");
    }

    /// **The common case on a radio**, and it must be silent: a node hears a
    /// frame on a shared medium naming neither itself nor anything it routes
    /// for. It is in neither role, so it does nothing — no delivery, no
    /// forward, and no warning.
    #[test]
    fn a_frame_for_neither_us_nor_anyone_we_route_for_is_ignored() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let (action, sink) = deliver(&mut engine, 2, make_mcast(&[mac(7), mac(8)], 10, b"d"));

        assert!(matches!(action, RoutingAction::Consumed));
        assert!(sink.frames.is_empty());
    }

    /// A destination list past capacity is refused **whole**, not processed in
    /// part. Only a member forging a list gets here — `MCAST_FANOUT` caps what
    /// an honest sender emits — and partial processing would deliver to an
    /// attacker-chosen prefix.
    #[test]
    fn an_oversize_destination_list_is_refused_whole() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let dests: Vec<Mac> = (0..MAX_MCAST_DESTS as u8 + 1)
            .map(|n| mac(n + 20))
            .collect();
        learn_route(&mut engine, 2, &[20, 21]);

        let (action, sink) = deliver(&mut engine, 3, make_mcast(&dests, 10, b"d"));

        assert!(matches!(action, RoutingAction::Consumed));
        assert!(sink.frames.is_empty(), "refused whole, not in part");
        assert_eq!(engine.mcast_oversize_lists(), 1);
    }

    /// A list at exactly capacity is still routed — the bound is inclusive.
    #[test]
    fn a_destination_list_at_capacity_is_still_routed() {
        // Wide enough to hold a route to every destination: the point of the
        // test is the multicast bound, not the originator table's.
        let mut engine: BatmanEngine<32> = crate::two_way(BatmanEngine::new(mac(1)));
        let ids: Vec<u8> = (0..MAX_MCAST_DESTS as u8).map(|n| n + 20).collect();
        learn_route(&mut engine, 2, &ids);
        let dests: Vec<Mac> = ids.iter().map(|n| mac(*n)).collect();

        let (_, sink) = deliver(&mut engine, 3, make_mcast(&dests, 10, b"d"));

        let groups = sink.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].1.len(), MAX_MCAST_DESTS);
        assert_eq!(engine.mcast_oversize_lists(), 0);
    }

    /// **Overflow is never silent.** A sink with no room for a group counts it,
    /// because dropping a destination group without a trace is the failure
    /// this design exists to remove.
    #[test]
    fn a_group_the_sink_cannot_take_is_counted() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4]);
        learn_route(&mut engine, 3, &[5]);

        let frame_bytes =
            make_link_frame(9, 1, ETH_P_BATMAN, make_mcast(&[mac(4), mac(5)], 10, b"d"));
        let mut buf = [0u8; 512];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let mut sink = CollectSink::bounded(1);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut sink,
        );

        assert_eq!(sink.frames.len(), 1, "the sink took what it had room for");
        assert_eq!(engine.mcast_emit_overflows(), 1, "and the rest was counted");
    }

    /// **A fan-out frame is delivered and never forwarded.**
    ///
    /// One transmission carried it to every next hop at once, and the merge
    /// that produced it discarded the per-next-hop grouping — so a receiver
    /// cannot tell which of the remaining destinations are its to carry and
    /// which were already delivered to a neighbour beside it. Forwarding them
    /// all, as every receiver would, storms the medium the fan-out exists to
    /// spare. This was measured: 2293 radio transmissions where one was
    /// wanted, before the rule existed.
    #[test]
    fn a_fanout_frame_is_delivered_but_never_forwarded() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4, 5]);

        let mut buf = [0u8; 512];
        let n = write_mcast(
            10,
            McastAuthForm::Signature,
            &[mac(1), mac(4), mac(5)],
            b"d",
            &mut buf,
        )
        .unwrap();

        let (action, sink) = deliver(&mut engine, 3, buf[..n].to_vec());

        assert!(
            matches!(action, RoutingAction::DeliverLocal),
            "we are named, so we still deliver"
        );
        assert!(
            sink.frames.is_empty(),
            "but nothing is forwarded, even though we have routes to 4 and 5"
        );
    }

    /// The same rule with this node *not* named: it is neither a destination
    /// nor a forwarder, so it does nothing at all.
    #[test]
    fn a_fanout_frame_naming_someone_else_is_ignored() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4, 5]);

        let mut buf = [0u8; 512];
        let n = write_mcast(
            10,
            McastAuthForm::Signature,
            &[mac(4), mac(5)],
            b"d",
            &mut buf,
        )
        .unwrap();

        let (action, sink) = deliver(&mut engine, 3, buf[..n].to_vec());

        assert!(matches!(action, RoutingAction::Consumed));
        assert!(sink.frames.is_empty());
    }

    /// The tag form is unaffected: a directed multicast frame is still routed
    /// onward, because its link destination named *this* node as the next hop
    /// and the grouping it carries is unambiguous.
    #[test]
    fn the_tag_form_still_forwards() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route(&mut engine, 2, &[4]);

        let (_, sink) = deliver(&mut engine, 3, make_mcast(&[mac(4)], 10, b"d"));

        assert_eq!(sink.groups().len(), 1);
    }

    /// A malformed frame — here, one claiming more destinations than it
    /// carries — is dropped without touching the sink.
    #[test]
    fn a_malformed_multicast_is_dropped() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut payload = make_mcast(&[mac(4)], 10, b"d");
        payload[3] = 200; // claims 200 destinations

        let (action, sink) = deliver(&mut engine, 2, payload);

        assert!(matches!(action, RoutingAction::Consumed));
        assert!(sink.frames.is_empty());
    }
}
#[cfg(test)]
mod cert_forwarding {
    //! The lazy-cert-distribution control packets (`BatmanPacketType::CertReq` /
    //! `BatmanPacketType::CertReply`), structurally identical to `BatmanPacketType::Unicast` and
    //! routed the same way: delivered locally on arrival at `dest`, relayed
    //! toward the next live hop otherwise. Crypto-free at the engine layer —
    //! the engine only moves bytes; verification lives in the router's auth
    //! state.

    use super::*;
    use crate::wire::BatmanCertReplyPacket;
    use crate::wire::BatmanCertReqPacket;

    fn make_cert_req(dest: u8, ttl: u8, payload: &[u8]) -> Vec<u8> {
        let hdr = BatmanCertReqPacket {
            packet_type: BatmanPacketType::CertReq.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            dest: mac(dest),
        };
        let mut data = hdr.as_bytes().to_vec();
        data.extend_from_slice(payload);
        data
    }

    fn make_cert_reply(dest: u8, ttl: u8, payload: &[u8]) -> Vec<u8> {
        let hdr = BatmanCertReplyPacket {
            packet_type: BatmanPacketType::CertReply.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            dest: mac(dest),
        };
        let mut data = hdr.as_bytes().to_vec();
        data.extend_from_slice(payload);
        data
    }

    /// A `BatmanPacketType::CertReq` addressed to us is delivered locally (to the
    /// router's auth state), like a unicast-for-self.
    #[test]
    fn cert_req_for_self_delivers_local() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_cert_req(1, 10, b"requester cert + sig");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::DeliverLocal));
    }

    /// An intermediate node forwards a `BatmanPacketType::CertReq` toward the next hop
    /// for the requested originator, decrementing TTL and preserving the
    /// requester's cert+signature body.
    #[test]
    fn cert_req_forwarded_to_next_hop() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Learn a route to node 5 via node 2.
        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut reply,
            &mut (),
        );

        // A CertReq for node 5 arrives; forward it toward node 2.
        let payload = make_cert_req(5, 10, b"cert body");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.dst, mac(2)); // next hop toward node 5
        assert_eq!(reply.protocol, ETH_P_BATMAN);
        let (fwd, rest) = BatmanCertReqPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(fwd.packet_type, BatmanPacketType::CertReq.as_u8());
        assert_eq!(fwd.dest, mac(5)); // final destination unchanged
        assert_eq!(fwd.ttl, 9); // decremented from 10
        assert_eq!(&rest[..b"cert body".len()], b"cert body");
    }

    /// A relay whose egress `reply` buffer is too small for the relayed
    /// header + body must drop the packet, not panic.
    #[test]
    fn cert_req_relay_skipped_when_reply_buffer_too_small() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut big_buf = [0u8; 256];
        let mut warmup_reply = LinkFrameDataMut::from(&mut big_buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut warmup_reply,
            &mut (),
        );

        let payload = make_cert_req(5, 10, b"cert body");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);

        let header_size = core::mem::size_of::<BatmanCertReqPacket>();
        let mut reply_buffer = vec![0u8; header_size];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // not forwarded
        assert_eq!(engine.relay_oversize_drops(), 1);
    }

    /// A `BatmanPacketType::CertReply` addressed to us is delivered locally.
    #[test]
    fn cert_reply_for_self_delivers_local() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_cert_reply(1, 10, b"the requested cert");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);
        let frame = parse_link_frame(&frame_bytes);

        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::DeliverLocal));
    }

    /// An intermediate node forwards a `BatmanPacketType::CertReply` toward the next hop
    /// for the original requester, decrementing TTL and preserving the cert
    /// body.
    #[test]
    fn cert_reply_forwarded_to_next_hop() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Learn a route to node 5 via node 2.
        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut reply,
            &mut (),
        );

        // A CertReply for node 5 arrives; forward it toward node 2.
        let payload = make_cert_reply(5, 10, b"cert body");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.dst, mac(2)); // next hop toward node 5
        assert_eq!(reply.protocol, ETH_P_BATMAN);
        let (fwd, rest) = BatmanCertReplyPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(fwd.packet_type, BatmanPacketType::CertReply.as_u8());
        assert_eq!(fwd.dest, mac(5));
        assert_eq!(fwd.ttl, 9);
        assert_eq!(&rest[..b"cert body".len()], b"cert body");
    }

    /// A relay whose egress `reply` buffer is too small for the relayed
    /// header + body must drop the packet, not panic.
    #[test]
    fn cert_reply_relay_skipped_when_reply_buffer_too_small() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut big_buf = [0u8; 256];
        let mut warmup_reply = LinkFrameDataMut::from(&mut big_buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut warmup_reply,
            &mut (),
        );

        let payload = make_cert_reply(5, 10, b"cert body");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);

        let header_size = core::mem::size_of::<BatmanCertReplyPacket>();
        let mut reply_buffer = vec![0u8; header_size];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // not forwarded
        assert_eq!(engine.relay_oversize_drops(), 1);
    }

    /// A `BatmanPacketType::CertReq` with an expired TTL is dropped rather than
    /// relayed, mirroring `unicast_forwarding::test_unicast_ttl_expiration`.
    #[test]
    fn cert_req_ttl_expiration() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut reply,
            &mut (),
        );

        // A fresh reply buffer: the warmup OGM above was itself re-flooded,
        // so the shared buffer's `protocol` would otherwise still hold that
        // stale value rather than reflecting this call.
        let mut reply_buffer2 = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer2[..]);
        let payload = make_cert_req(5, 1, b"cert body");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // not forwarded, TTL expired
    }

    /// A `BatmanPacketType::CertReq` for an unknown destination is dropped, mirroring
    /// `unicast_forwarding::test_unicast_unknown_destination`.
    #[test]
    fn cert_req_unknown_destination() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_cert_req(99, 10, b"cert body");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // no route known
    }

    /// A `BatmanPacketType::CertReply` with an expired TTL is dropped rather than
    /// relayed.
    #[test]
    fn cert_reply_ttl_expiration() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut reply,
            &mut (),
        );

        // A fresh reply buffer: the warmup OGM above was itself re-flooded,
        // so the shared buffer's `protocol` would otherwise still hold that
        // stale value rather than reflecting this call.
        let mut reply_buffer2 = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer2[..]);
        let payload = make_cert_reply(5, 1, b"cert body");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // not forwarded, TTL expired
    }

    /// A `BatmanPacketType::CertReply` for an unknown destination is dropped.
    #[test]
    fn cert_reply_unknown_destination() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_cert_reply(99, 10, b"cert body");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0); // no route known
    }
}

#[cfg(test)]
mod route_expiry {
    use core::time::Duration;

    use super::*;
    use crate::MAX_MISSED_OGMS;

    /// Feed one OGM for originator `orig` arriving via immediate neighbor `via`
    /// at virtual instant `now`, driving the engine's receive path.  The path is
    /// stamped with `now`, and successive OGMs teach the path its observed
    /// cadence; ageing then keys on that learned interval (see
    /// [`BatmanEngine::purge_stale`]).  With no interface configured here the
    /// purge budget seeds from [`DEFAULT_OGM_INTERVAL`](crate::DEFAULT_OGM_INTERVAL)
    /// (1 s) until a second OGM gives a gap to measure, so one elapsed second
    /// behaves like the old "one round".
    fn feed_ogm(
        engine: &mut BatmanEngine<8>,
        orig: u8,
        via: u8,
        seqno: u32,
        tq: u8,
        now: Duration,
    ) {
        let ogm = make_ogm(orig, seqno, tq, 50);
        let frame = make_link_frame(via, 0xff, ETH_P_BATMAN, ogm);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(now, parse_link_frame(&frame), None, &mut reply, &mut ());
    }

    /// One second past the seeded purge budget (`MAX_MISSED_OGMS × 1 s`): a path
    /// last heard at t=0 has aged out by this instant.
    fn aged_out_at() -> Duration {
        Duration::from_secs(MAX_MISSED_OGMS as u64 + 1)
    }

    /// `next_hop` follows the highest-TQ path while it is fresh, but once that
    /// path goes stale (no refresh within its purge budget) it falls back to a
    /// surviving lower-TQ path rather than returning the silent neighbor.
    #[test]
    fn next_hop_skips_stale_path_for_fresher_alternate() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Originator 9 is reachable via neighbor 2 (high TQ) and neighbor 3
        // (low TQ), both heard at t=0.
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        feed_ogm(&mut engine, 9, 3, 1, 100, Duration::ZERO);
        assert_eq!(engine.next_hop(Duration::ZERO, mac(9)), Some(mac(2)));

        // Time advances past the budget; only the via-3 path is refreshed, so
        // via-2 (last heard at t=0) is now stale.
        let t = aged_out_at();
        feed_ogm(&mut engine, 9, 3, 2, 100, t);

        // The stale higher-TQ via-2 path is skipped in favor of fresh via-3.
        assert_eq!(engine.next_hop(t, mac(9)), Some(mac(3)));
    }

    /// A destination all of whose paths have aged out has no next hop.
    #[test]
    fn next_hop_is_none_when_all_paths_stale() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);

        assert_eq!(engine.next_hop(aged_out_at(), mac(9)), None);
    }

    /// A path refreshed every interval stays live indefinitely: gap counting
    /// must reset on each refresh, not accumulate.
    #[test]
    fn next_hop_stays_live_while_refreshed_each_round() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        for round in 0..(MAX_MISSED_OGMS + 5) {
            let now = Duration::from_secs(round as u64);
            feed_ogm(&mut engine, 9, 2, round + 1, 255, now);
            assert_eq!(engine.next_hop(now, mac(9)), Some(mac(2)), "round {round}");
        }
    }

    /// The periodic sweep prunes individual stale paths from survivors,
    /// recomputes the cached best hop from what remains, and evicts an originator
    /// left with no live path.
    #[test]
    fn purge_stale_evicts_dead_originator_and_recomputes_best() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Originator 9 via neighbor 2 (high TQ) and neighbor 3 (low TQ) at t=0;
        // originator 8 via neighbor 4 at t=0 only.
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        feed_ogm(&mut engine, 9, 3, 1, 100, Duration::ZERO);
        feed_ogm(&mut engine, 8, 4, 1, 255, Duration::ZERO);
        assert_eq!(engine.originator_table.len(), 2);
        // Initially 9's best hop is the high-TQ via-2 path.
        assert_eq!(engine.lookup_route(mac(9)), Some(mac(2)));

        // Refresh only 9-via-3 past the budget, then sweep: 9-via-2 and the
        // whole originator 8 have gone stale.
        let t = aged_out_at();
        feed_ogm(&mut engine, 9, 3, 2, 100, t);
        engine.purge_stale(t);

        // Originator 8 is gone; originator 9 survives on its one fresh path.
        assert_eq!(engine.originator_table.len(), 1);
        let r = &engine.originator_table[&mac(9)];
        assert_eq!(r.neighbor_ident, mac(9));
        assert_eq!(r.paths.len(), 1);
        assert_eq!(r.paths[0].neighbor_ident, mac(3));
        // Cached best hop recomputed from the surviving (lower-TQ) path.
        assert_eq!(r.best_next_hop, Some(mac(3)));
        assert_eq!(r.max_tq, 90);
    }
}

mod keepalive_deprioritization {
    use core::time::Duration;

    use super::*;

    /// Feed one OGM for originator `orig` arriving via immediate neighbor
    /// `via` at virtual instant `now` (mirrors `route_expiry::feed_ogm`).
    fn feed_ogm(
        engine: &mut BatmanEngine<8>,
        orig: u8,
        via: u8,
        seqno: u32,
        tq: u8,
        now: Duration,
    ) {
        let ogm = make_ogm(orig, seqno, tq, 50);
        let frame = make_link_frame(via, 0xff, ETH_P_BATMAN, ogm);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(now, parse_link_frame(&frame), None, &mut reply, &mut ());
    }

    /// Feed one keep-alive heartbeat from immediate neighbor `via` at `now`.
    fn feed_keepalive(engine: &mut BatmanEngine<8>, via: u8, now: Duration) {
        let pkt = crate::wire::BatmanKeepAlivePacket {
            packet_type: crate::wire::BatmanPacketType::Keepalive.as_u8(),
            version: BATMAN_VERSION,
        };
        use zerocopy::IntoBytes;
        let frame = make_link_frame(via, 0xff, ETH_P_BATMAN, pkt.as_bytes().to_vec());
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(now, parse_link_frame(&frame), None, &mut reply, &mut ());
    }

    /// `next_hop` prefers a live, lower-TQ alternate path over a higher-TQ
    /// path whose relaying neighbor has missed its keep-alive budget — the
    /// feature's core promise. The reported `best_next_hop`/`max_tq` follow at
    /// the next sweep, and again as soon as the keep-alive resumes (#117).
    #[test]
    fn next_hop_prefers_live_alternate_over_higher_tq_missed_keepalive_path() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        // Originator 9 reachable via neighbor 2 (TQ 255) and neighbor 3 (TQ 100).
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        feed_ogm(&mut engine, 9, 3, 1, 100, Duration::ZERO);
        // Neighbor 2's own OGM, so it's a known originator in its own right —
        // a keep-alive is only accepted from a neighbor we've actually heard
        // an OGM from.
        feed_ogm(&mut engine, 2, 2, 1, 255, Duration::ZERO);
        // Arm keep-alive tracking for neighbor 2 with a 1s learned cadence;
        // neighbor 3 never sends keep-alives at all (opt-in by observation).
        feed_keepalive(&mut engine, 2, Duration::ZERO);
        feed_keepalive(&mut engine, 2, Duration::from_secs(1));

        // Before any miss, the higher-TQ via-2 path still wins.
        assert_eq!(
            engine.next_hop(Duration::from_secs(1), mac(9)),
            Some(mac(2))
        );

        // Advance well past neighbor 2's keep-alive budget (3 * 1s = 3s) while
        // its OGM path is still otherwise fresh (well within the OGM budget).
        let t = Duration::from_secs(5);
        assert_eq!(
            engine.next_hop(t, mac(9)),
            Some(mac(3)),
            "a missed keep-alive must lose to a live alternate even with lower raw TQ"
        );

        // The sweep brings the report into line with forwarding.
        engine.purge_stale(t);
        assert_eq!(engine.lookup_route(mac(9)), Some(mac(3)));
        assert_eq!(engine.originator_table[&mac(9)].max_tq, 90);

        // And a resumed heartbeat restores both, without waiting for a sweep.
        feed_keepalive(&mut engine, 2, t);
        assert_eq!(engine.next_hop(t, mac(9)), Some(mac(2)));
        assert_eq!(engine.lookup_route(mac(9)), Some(mac(2)));
        // 255 minus the per-hop OGM penalty (10) applied in `handle_ogm`.
        assert_eq!(engine.originator_table[&mac(9)].max_tq, 245);
    }

    /// When every path to a destination has missed its keep-alive budget (or
    /// never had one armed), `next_hop` still returns the best of them rather
    /// than `None` — a keep-alive miss deprioritizes, it never evicts.
    /// Eviction remains `path_stale`/`purge_stale`'s job alone.
    #[test]
    fn next_hop_returns_missed_path_when_it_is_the_only_one() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        feed_keepalive(&mut engine, 2, Duration::ZERO);
        feed_keepalive(&mut engine, 2, Duration::from_secs(1));

        // Past the keep-alive budget (3 * 1s = 3s since t=1) but within the
        // (much longer, 6 * 1s = 6s since t=0) OGM staleness budget, so
        // `path_stale` alone would not have evicted this path yet.
        let t = Duration::from_secs(5);
        assert_eq!(engine.next_hop(t, mac(9)), Some(mac(2)));
    }
}

mod keepalive_timers {
    use core::time::Duration;

    use super::*;

    /// An interface that is never configured for keep-alive never appears as
    /// due, at any instant — opt-in per interface, unlike the always-armed
    /// OGM Trickle timer.
    #[test]
    fn unconfigured_interface_never_due() {
        let engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        assert_eq!(engine.due_keepalive_interface(Duration::ZERO), None);
        assert_eq!(
            engine.due_keepalive_interface(Duration::from_secs(1_000_000)),
            None
        );
    }

    /// Once configured with `Some(interval)`, repeated emission never grows
    /// the schedule past the configured interval — unlike the OGM Trickle
    /// timer's doubling backoff, a keep-alive fires at a fixed cadence.
    #[test]
    fn fixed_cadence_never_backs_off() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let interval = Duration::from_secs(5);
        engine.configure_interface_keepalive(0, Some(interval), Duration::ZERO);

        for _ in 0..10 {
            engine.on_keepalive_emitted(0, Duration::ZERO);
        }
        let next = engine.next_keepalive_after(Duration::ZERO);
        assert!(
            next <= interval,
            "keep-alive cadence must never back off past its configured interval, got {next:?}"
        );
    }

    /// `reset_ogm_timers` (fired on every OGM-driven topology change) must
    /// never disturb the independent keep-alive schedule — the two timer
    /// banks are deliberately separate.
    #[test]
    fn reset_ogm_timers_does_not_touch_keepalive_timers() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.configure_interface_ogm(
            0,
            Duration::from_secs(1),
            Duration::from_secs(64),
            Duration::ZERO,
        );
        engine.configure_interface_keepalive(0, Some(Duration::from_secs(5)), Duration::ZERO);

        for _ in 0..10 {
            engine.on_keepalive_emitted(0, Duration::ZERO);
        }
        let before = engine.next_keepalive_after(Duration::ZERO);

        engine.reset_ogm_timers(Duration::ZERO);

        assert_eq!(
            engine.next_keepalive_after(Duration::ZERO),
            before,
            "reset_ogm_timers must not touch the keep-alive timer bank"
        );
    }
}

#[cfg(test)]
mod adaptive_backoff {
    use core::time::Duration;

    use super::*;

    const I_MIN: Duration = Duration::from_secs(1);
    const I_MAX: Duration = Duration::from_secs(64);

    /// Feed one OGM from `orig` via `via` through the receive path at `now`.
    fn feed_ogm(
        engine: &mut BatmanEngine<8>,
        orig: u8,
        via: u8,
        seqno: u32,
        tq: u8,
        now: Duration,
    ) {
        let ogm = make_ogm(orig, seqno, tq, 50);
        let frame = make_link_frame(via, 0xff, ETH_P_BATMAN, ogm);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(now, parse_link_frame(&frame), None, &mut reply, &mut ());
    }

    /// Interfaces configured with different bounds schedule on their own clocks:
    /// the faster link is due first and is the one `due_interface` selects.
    #[test]
    fn interfaces_with_distinct_bounds_schedule_independently() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        // Interface 0 is a fast link (sub-second floor); interface 1 is slow.
        engine.configure_interface_ogm(0, I_MIN, Duration::from_secs(4), Duration::ZERO);
        engine.configure_interface_ogm(1, Duration::from_secs(5), I_MAX, Duration::ZERO);

        // The soonest due is the fast link, within its [i_min/2, i_min) window.
        let next = engine.next_broadcast_after(Duration::ZERO);
        assert!(
            next < I_MIN,
            "fast link should be due within i_min, got {next:?}"
        );

        // Nothing is due at t=0 (both first-fires are strictly in the future).
        assert_eq!(engine.due_interface(Duration::ZERO), None);
        // By t=2s the fast link is overdue but the slow link (>=2.5s) is not.
        assert_eq!(engine.due_interface(Duration::from_secs(2)), Some(0));
    }

    /// Emitting on an interface backs its timer off; an inconsistent OGM (here a
    /// newly discovered originator) snaps every interface back to `i_min`, while
    /// a consistent re-heard OGM leaves the grown interval untouched.
    #[test]
    fn inconsistency_resets_backoff_consistency_does_not() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, Duration::ZERO);

        // Back the interface off several rounds so its next fire is well beyond
        // i_min (each on_emit doubles the interval).
        for _ in 0..5 {
            engine.on_interface_emitted(0, Duration::ZERO);
        }
        let grown = engine.next_broadcast_after(Duration::ZERO);
        assert!(grown > I_MIN, "interval should have grown, got {grown:?}");

        // A consistent OGM we have already converged on must not reset backoff.
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO); // first sight => inconsistent
        engine.reset_ogm_timers(Duration::ZERO); // re-grow deterministically below
        for _ in 0..5 {
            engine.on_interface_emitted(0, Duration::ZERO);
        }
        let grown = engine.next_broadcast_after(Duration::ZERO);
        feed_ogm(&mut engine, 9, 2, 2, 255, Duration::ZERO); // re-heard, nothing new
        assert_eq!(
            engine.next_broadcast_after(Duration::ZERO),
            grown,
            "a consistent OGM must not disturb the backoff"
        );

        // A brand-new originator is an inconsistency: backoff snaps to i_min.
        feed_ogm(&mut engine, 8, 3, 1, 255, Duration::ZERO);
        let after = engine.next_broadcast_after(Duration::ZERO);
        assert!(
            after < I_MIN,
            "a new originator must reset backoff to i_min, got {after:?}"
        );
    }

    /// An equal-quality copy of an already-known route arriving via a *different*
    /// neighbor must not be treated as a topology change.  In a redundant mesh
    /// the same originator is heard via several equal-cost neighbors every round;
    /// if each such copy flipped `best_next_hop` it would latch a spurious
    /// inconsistency and pin the Trickle backoff at `i_min` forever (the
    /// "reflexive reset" failure).  The incumbent next hop must stick, leaving
    /// the grown backoff untouched.
    #[test]
    fn equal_quality_alternate_path_does_not_reset_backoff() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, Duration::ZERO);

        // Converge on a route to originator 9 via neighbor 2, then clear the
        // resulting reset and back the interface off several rounds.
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        engine.reset_ogm_timers(Duration::ZERO);
        for _ in 0..5 {
            engine.on_interface_emitted(0, Duration::ZERO);
        }
        let grown = engine.next_broadcast_after(Duration::ZERO);
        assert!(grown > I_MIN, "interval should have grown, got {grown:?}");

        // The same originator, same seqno, *equal* TQ, but heard via a different
        // neighbor (3).  This is a redundant equal-cost path, not a change.
        feed_ogm(&mut engine, 9, 3, 1, 255, Duration::ZERO);
        assert_eq!(
            engine.next_broadcast_after(Duration::ZERO),
            grown,
            "an equal-cost alternate path must not disturb the backoff"
        );
    }

    /// A next-hop change toward an *already known* originator must NOT reset the
    /// backoff.  Our OGM advertises only ourselves, so which neighbor we forward
    /// through tells the mesh nothing new — and in a dense mesh the per-seqno TQ
    /// jitter from varying flood paths would otherwise flip `best_next_hop` every
    /// round and pin the whole mesh at `i_min`.  The route still switches; only
    /// the Trickle reset is withheld (a genuinely lost route resets via the purge
    /// sweep instead).
    #[test]
    fn better_next_hop_switches_route_without_resetting_backoff() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, Duration::ZERO);

        // Converge on originator 9 via neighbor 2 at full quality, then let the
        // incumbent's quality degrade (a lower-TQ OGM via the same neighbor).
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        feed_ogm(&mut engine, 9, 2, 2, 200, Duration::ZERO);

        // Clear the resulting resets and back the interface well off.
        engine.reset_ogm_timers(Duration::ZERO);
        for _ in 0..5 {
            engine.on_interface_emitted(0, Duration::ZERO);
        }
        let grown = engine.next_broadcast_after(Duration::ZERO);
        assert!(grown > I_MIN, "interval should have grown, got {grown:?}");

        // Neighbor 3 now offers strictly higher quality than the degraded
        // incumbent: the route must switch to neighbor 3...
        feed_ogm(&mut engine, 9, 3, 3, 255, Duration::ZERO);
        assert_eq!(
            engine.lookup_route(mac(9)),
            Some(mac(3)),
            "the route should switch to the strictly better next hop"
        );
        // ...but the backoff must be left untouched: a next-hop change is not an
        // inconsistency in our own advertised state.
        assert_eq!(
            engine.next_broadcast_after(Duration::ZERO),
            grown,
            "a next-hop change must not disturb the Trickle backoff"
        );
    }

    /// Drive a node's own OGM emission exactly as the production driver does
    /// (`poll_due_ogms`): on every wake-up, emit one OGM for *each* interface
    /// whose Trickle timer is due, advancing both the round counter
    /// (`sequence_number`, bumped once per `produce_periodic_broadcast`) and
    /// that interface's backoff.  The deterministic test harness used by the
    /// integration tests does **not** do this — it floods a single OGM out all
    /// interfaces per round and bumps the round counter exactly once — which is
    /// why those tests cannot observe the rate-decoupling bug exercised below.
    fn run_local_emissions(engine: &mut BatmanEngine<8>, now: Duration, buf: &mut [u8]) {
        while let Some(idx) = engine.due_interface(now) {
            engine.produce_periodic_broadcast(now, buf);
            engine.on_interface_emitted(idx, now);
        }
    }

    /// **Regression for a real convergence bug.**  Route ageing is gap-counted
    /// in *this node's own* OGM rounds (`sequence_number`), but a multi-interface
    /// node bumps that counter once per interface per Trickle tick — so its
    /// round counter races far ahead of the cadence at which it hears any single
    /// neighbour.  A neighbour that is plainly alive (emitting steadily, well
    /// inside `i_max`) is then purged simply because *we* talk faster than *it*
    /// does, especially right after a reset when our timers are at `i_min` while
    /// the neighbour is still backed off near `i_max`.  Each purge re-discovers
    /// the neighbour (a fresh "new originator" inconsistency), which resets our
    /// timers to `i_min`, which makes us race ahead again: the route flaps
    /// forever and the backoff never settles at `i_max`.
    ///
    /// This drives the production pacing path directly and asserts the route to a
    /// steadily-emitting neighbour is never lost.
    #[test]
    fn live_neighbor_emitting_steadily_is_not_purged_by_faster_local_rounds() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        // A well-connected node: three interfaces, so it emits three OGMs (and
        // bumps its round counter three times) per Trickle tick.
        for idx in 0..3 {
            engine.configure_interface_ogm(idx, I_MIN, I_MAX, Duration::ZERO);
        }

        let mut buf = [0u8; 256];
        let neighbor = 2u8;
        // The neighbour announces itself steadily, comfortably *inside* i_max,
        // so it is unambiguously alive the whole time.
        let neighbor_interval = Duration::from_secs(30);
        let mut neighbor_seqno = 0u32;
        let mut last_neighbor_emit = Duration::ZERO;

        let mut now = Duration::ZERO;
        // Seed the table with one OGM from the neighbour.
        neighbor_seqno += 1;
        feed_ogm(&mut engine, neighbor, neighbor, neighbor_seqno, 255, now);

        let end = Duration::from_secs(600);
        while now < end {
            run_local_emissions(&mut engine, now, &mut buf);

            if now.saturating_sub(last_neighbor_emit) >= neighbor_interval {
                neighbor_seqno += 1;
                feed_ogm(&mut engine, neighbor, neighbor, neighbor_seqno, 255, now);
                last_neighbor_emit = now;
            }

            assert!(
                engine.lookup_route(mac(neighbor)).is_some(),
                "route to a live, steadily-emitting neighbour was purged at {now:?}"
            );

            // Advance to the next event: our soonest due interface, or the
            // neighbour's next scheduled emission.
            let next_local = now + engine.next_broadcast_after(now);
            let next_neighbor = last_neighbor_emit + neighbor_interval;
            now = next_local.min(next_neighbor);
        }
    }

    /// **Regression for the "periodicity never settles" symptom.**  With no real
    /// topology change after the initial discovery, the route to the (alive)
    /// neighbour must appear exactly once and then stay put.  Under the
    /// rate-decoupling bug it flaps continuously — each spurious purge
    /// re-discovers the neighbour, which resets the Trickle timers, so the
    /// backoff is pinned near `i_min` and the mesh never quiets.  Counting the
    /// route's presence transitions is timing-independent: a converged mesh has
    /// exactly one (absent → present, at discovery).
    #[test]
    fn route_to_stable_neighbor_does_not_flap() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        for idx in 0..3 {
            engine.configure_interface_ogm(idx, I_MIN, I_MAX, Duration::ZERO);
        }

        let mut buf = [0u8; 256];
        let neighbor = 2u8;
        let neighbor_interval = Duration::from_secs(30);
        let mut neighbor_seqno = 0u32;
        let mut last_neighbor_emit = Duration::ZERO;

        let mut now = Duration::ZERO;
        let mut present = engine.lookup_route(mac(neighbor)).is_some();
        let mut transitions = 0u32;

        let end = Duration::from_secs(600);
        while now < end {
            run_local_emissions(&mut engine, now, &mut buf);
            if now.saturating_sub(last_neighbor_emit) >= neighbor_interval || neighbor_seqno == 0 {
                neighbor_seqno += 1;
                feed_ogm(&mut engine, neighbor, neighbor, neighbor_seqno, 255, now);
                last_neighbor_emit = now;
            }

            let now_present = engine.lookup_route(mac(neighbor)).is_some();
            if now_present != present {
                transitions += 1;
                present = now_present;
            }

            let next_local = now + engine.next_broadcast_after(now);
            let next_neighbor = last_neighbor_emit + neighbor_interval;
            now = next_local.min(next_neighbor);
        }

        // Exactly one transition (absent → present at discovery); anything more
        // is the route flapping because the mesh never converged.
        assert_eq!(
            transitions, 1,
            "route to a stable neighbour flapped {transitions} times instead of converging once"
        );
    }
}

/// The local link-quality clamp on advertised OGM TQ (the `local_quality`
/// argument to `handle_rx`): a neighbor cannot advertise a path better than the
/// link we measure to it.
mod tq_clamp {
    use super::*;

    /// An OGM advertising a perfect path is capped at our poor measured link to
    /// the relaying neighbor — the inflated-TQ blackhole defense.
    #[test]
    fn clamp_caps_tq_at_local_link_quality() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let ogm = make_ogm(2, 1, 255, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let frame = parse_link_frame(&frame_bytes);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(
            core::time::Duration::ZERO,
            frame,
            Some(50),
            &mut reply,
            &mut (),
        );
        assert_eq!(engine.originator_table[&mac(2)].max_tq, 50);
    }

    /// A strong measured link applies no extra reduction: only the normal
    /// one-hop attenuation (255 - 10 = 245) remains.
    #[test]
    fn no_clamp_when_local_link_is_strong() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let ogm = make_ogm(2, 1, 255, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let frame = parse_link_frame(&frame_bytes);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(
            core::time::Duration::ZERO,
            frame,
            Some(255),
            &mut reply,
            &mut (),
        );
        assert_eq!(engine.originator_table[&mac(2)].max_tq, 245);
    }

    /// The clamp is a floor, never a boost: a measured link better than the
    /// attenuated advertised TQ leaves the TQ at the attenuated value
    /// (100 - 10 = 90), not raised toward the link quality.
    #[test]
    fn clamp_never_raises_tq() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let ogm = make_ogm(2, 1, 100, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let frame = parse_link_frame(&frame_bytes);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(
            core::time::Duration::ZERO,
            frame,
            Some(200),
            &mut reply,
            &mut (),
        );
        assert_eq!(engine.originator_table[&mac(2)].max_tq, 90);
    }

    /// The plain (un-metered) `handle_rx` applies no clamp, preserving the
    /// pre-existing behavior for callers that do not measure link quality.
    #[test]
    fn unmetered_handle_rx_applies_no_clamp() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let ogm = make_ogm(2, 1, 255, 50);
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let frame = parse_link_frame(&frame_bytes);
        let mut reply_buffer = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut reply_buffer[..]);

        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());
        assert_eq!(engine.originator_table[&mac(2)].max_tq, 245);
    }
}

#[cfg(test)]
mod echo_forwarding {
    //! The reachability-probe pair (`BatmanPacketType::EchoRequest` /
    //! `BatmanPacketType::EchoReply`), routed like a unicast — delivered
    //! locally on arrival at `dest`, relayed toward the next live hop
    //! otherwise — with one addition no other packet type has: each relay
    //! *counts itself*, so the probe carries its own path length home. What a
    //! probe means (a session, an interval, a round-trip time) is the router's
    //! business; the engine only moves bytes and counts hops.

    use super::*;
    use crate::wire::BatmanEchoPacket;

    pub(super) fn make_echo(
        ty: BatmanPacketType,
        dest: u8,
        orig: u8,
        ttl: u8,
        hops: u8,
        pad: &[u8],
    ) -> Vec<u8> {
        let hdr = BatmanEchoPacket {
            packet_type: ty.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            dest: mac(dest),
            orig: mac(orig),
            seqno: 7u16.to_be(),
            req_hops: 0,
            hops,
        };
        let mut data = hdr.as_bytes().to_vec();
        data.extend_from_slice(pad);
        data
    }

    /// Teach `engine` a route to node 5 via node 2, so the relay tests below
    /// have somewhere to forward to.
    fn learn_route_to_5(engine: &mut BatmanEngine<8>) {
        let ogm = make_ogm(5, 1, 255, 50);
        let frame_ogm = make_link_frame(2, 0xff, ETH_P_BATMAN, ogm);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_ogm),
            None,
            &mut reply,
            &mut (),
        );
    }

    /// An `EchoRequest` addressed to us is delivered locally, so the router can
    /// answer it. Delivery, not consumption: answering is the whole point.
    #[test]
    fn echo_request_for_self_delivers_local() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_echo(BatmanPacketType::EchoRequest, 1, 9, 50, 0, b"pad");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);

        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::DeliverLocal));
    }

    /// An `EchoReply` addressed to us is delivered locally too, so the router
    /// can credit it against the probe it answers.
    #[test]
    fn echo_reply_for_self_delivers_local() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_echo(BatmanPacketType::EchoReply, 1, 9, 50, 0, b"pad");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);

        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::DeliverLocal));
    }

    /// The relay behaviour that makes a probe a *measurement*: an intermediate
    /// node forwards toward the next hop, decrements TTL like any unicast, and
    /// increments `hops` so the count arriving at the far end is the number of
    /// relays the probe actually crossed. The pad body rides along untouched —
    /// it is what the responder echoes back.
    #[test]
    fn echo_request_relay_decrements_ttl_and_counts_the_hop() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route_to_5(&mut engine);

        let payload = make_echo(BatmanPacketType::EchoRequest, 5, 9, 10, 3, b"pad bytes");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.dst, mac(2), "relayed toward the next hop for node 5");
        assert_eq!(reply.protocol, ETH_P_BATMAN);
        let (fwd, rest) = BatmanEchoPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(fwd.packet_type, BatmanPacketType::EchoRequest.as_u8());
        assert_eq!(fwd.dest, mac(5), "final destination unchanged");
        assert_eq!(fwd.orig, mac(9), "the pinger's identity is preserved");
        assert_eq!(u16::from_be(fwd.seqno), 7, "sequence number is echoed on");
        assert_eq!(fwd.ttl, 9, "TTL decremented from 10");
        assert_eq!(fwd.hops, 4, "this relay counted itself");
        assert_eq!(&rest[..b"pad bytes".len()], b"pad bytes");
    }

    /// A reply relays by the same rules, counting its own return path.
    #[test]
    fn echo_reply_relay_counts_the_hop() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route_to_5(&mut engine);

        let payload = make_echo(BatmanPacketType::EchoReply, 5, 9, 10, 0, b"pad");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        let (fwd, _) = BatmanEchoPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(fwd.packet_type, BatmanPacketType::EchoReply.as_u8());
        assert_eq!(fwd.hops, 1);
    }

    /// `hops` saturates rather than wrapping. A `hops` that rolled over would
    /// report a two-hop path as a 258-hop one; TTL is what actually bounds the
    /// relay, and it has already expired long before this matters.
    #[test]
    fn echo_hop_count_saturates() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route_to_5(&mut engine);

        let payload = make_echo(BatmanPacketType::EchoRequest, 5, 9, 10, u8::MAX, b"");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        let (fwd, _) = BatmanEchoPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(fwd.hops, u8::MAX);
    }

    /// An expired TTL drops the probe rather than relaying it, exactly as for a
    /// unicast — loop protection does not get an exemption for diagnostics.
    #[test]
    fn echo_request_ttl_expiration() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route_to_5(&mut engine);

        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let payload = make_echo(BatmanPacketType::EchoRequest, 5, 9, 1, 0, b"pad");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0, "not forwarded, TTL expired");
    }

    /// A probe for a destination with no live route is dropped. The pinger
    /// hears nothing back and times the probe out, which is the honest answer:
    /// this node cannot reach the target either.
    #[test]
    fn echo_request_unknown_destination() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = make_echo(BatmanPacketType::EchoRequest, 99, 9, 50, 0, b"pad");
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0, "no route known");
    }

    /// A relay whose egress buffer cannot hold the header plus body drops the
    /// probe and records it, rather than panicking or truncating a measurement
    /// into a lie.
    #[test]
    fn echo_relay_skipped_when_reply_buffer_too_small() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        learn_route_to_5(&mut engine);

        let payload = make_echo(BatmanPacketType::EchoRequest, 5, 9, 10, 0, b"pad bytes");
        let frame_bytes = make_link_frame(3, 1, ETH_P_BATMAN, payload);

        // One byte short of the header plus the pad body.
        let mut small = [0u8; core::mem::size_of::<BatmanEchoPacket>() + b"pad bytes".len() - 1];
        let mut reply = LinkFrameDataMut::from(&mut small[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0, "not forwarded");
        assert_eq!(engine.relay_oversize_drops(), 1);
    }

    /// A truncated header is dropped rather than parsed out of adjacent bytes —
    /// this is remotely-supplied input on a hot path.
    #[test]
    fn malformed_echo_is_dropped() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let payload = vec![BatmanPacketType::EchoRequest.as_u8(), 5, 50];
        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0);
    }
}

#[cfg(test)]
mod protocol_version {
    use super::*;

    /// **`version` is checked, not decoration.**
    ///
    /// It was written as `5` on every packet this codebase emits and read on
    /// none of them — a grep found it only in constructors and test
    /// assertions. Design 17 changes `Mcast`'s layout on a flag day, and the
    /// version is what makes that flag day diagnosable: a node meeting the
    /// other shape must reject it *on the version* rather than take a
    /// destination count as the first byte of a MAC and route on the garbage
    /// address that yields.
    ///
    /// Landing the check before the layout moves (design 17 §9.5) is what puts
    /// it in deployed nodes in time to do that job.
    #[test]
    fn handle_rx_drops_a_frame_whose_protocol_version_we_do_not_speak() {
        for version in [0u8, 1, BATMAN_VERSION - 1, BATMAN_VERSION + 1, 255] {
            let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

            let mut payload = make_ogm(2, 100, 255, 50);
            payload[1] = version;
            let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);

            let mut buf = [0u8; 256];
            let mut reply = LinkFrameDataMut::from(&mut buf[..]);
            let action = engine.handle_rx(
                core::time::Duration::ZERO,
                parse_link_frame(&frame_bytes),
                None,
                &mut reply,
                &mut (),
            );

            assert!(
                matches!(action, RoutingAction::Consumed),
                "version {version} must be consumed, not routed"
            );
            assert_eq!(
                engine.originator_table.len(),
                0,
                "version {version} must not teach us an originator"
            );
            assert_eq!(
                reply.protocol, 0,
                "version {version} must not be re-flooded"
            );
        }
    }

    /// The other half of the rule, and the one an over-eager check breaks: the
    /// version we *do* speak is still processed normally.
    #[test]
    fn handle_rx_still_accepts_the_current_protocol_version() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let mut payload = make_ogm(2, 100, 255, 50);
        payload[1] = BATMAN_VERSION;
        let frame_bytes = make_link_frame(2, 0xff, ETH_P_BATMAN, payload);

        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(
            engine.originator_table.len(),
            1,
            "the current version must still be learned from"
        );
    }

    /// A one-byte payload has a sub-type and no version field at all. The
    /// check reads `payload[1]`, so this is the bounds case that decides
    /// whether it panics on remotely-supplied input.
    #[test]
    fn handle_rx_drops_a_payload_too_short_to_hold_a_version() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));

        let frame_bytes = make_link_frame(2, 1, ETH_P_BATMAN, vec![BatmanPacketType::Ogm.as_u8()]);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parse_link_frame(&frame_bytes),
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0);
    }
}

/// What the originator record reports (`best_next_hop` / `max_tq`, which the
/// management API serves) is the hop [`BatmanEngine::next_hop`] forwards on
/// (#117).
mod reported_next_hop {
    use core::time::Duration;

    use super::*;

    /// Feed one OGM for originator `orig` arriving via neighbor `via` at `now`.
    fn feed_ogm(
        engine: &mut BatmanEngine<8>,
        orig: u8,
        via: u8,
        seqno: u32,
        tq: u8,
        now: Duration,
    ) {
        let ogm = make_ogm(orig, seqno, tq, 50);
        let frame = make_link_frame(via, 0xff, ETH_P_BATMAN, ogm);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(now, parse_link_frame(&frame), None, &mut reply, &mut ());
    }

    /// Assert the record for `orig` reports `hop`, and that forwarding agrees.
    fn assert_reports(engine: &BatmanEngine<8>, now: Duration, orig: u8, hop: u8, tq: u8) {
        assert_eq!(engine.next_hop(now, mac(orig)), Some(mac(hop)), "forwarded");
        let record = &engine.originator_table[&mac(orig)];
        assert_eq!(record.best_next_hop, Some(mac(hop)), "reported");
        assert_eq!(record.max_tq, tq, "reported TQ");
    }

    /// Two equal paths: the report used to keep the first one heard while
    /// forwarding took the other. Both keep the one in use.
    #[test]
    fn equal_paths_report_the_one_forwarded_on() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        feed_ogm(&mut engine, 9, 3, 1, 255, Duration::ZERO);

        assert_reports(&engine, Duration::ZERO, 9, 2, 245);
    }

    /// The reported hop degrades below an alternate: the report must move with
    /// forwarding rather than wait for the alternate to be heard again.
    #[test]
    fn a_degraded_hop_is_replaced_in_the_report_at_once() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        feed_ogm(&mut engine, 9, 2, 1, 255, Duration::ZERO);
        feed_ogm(&mut engine, 9, 3, 1, 200, Duration::ZERO);
        feed_ogm(&mut engine, 9, 2, 2, 100, Duration::ZERO);

        assert_reports(&engine, Duration::ZERO, 9, 3, 190);
    }
}

/// Whether `reply` carries nothing but, at most, the `OgmEcho` a direct OGM is
/// answered with in place of a re-flood.
fn not_reflooded(reply: &LinkFrameDataMut<'_>) -> bool {
    reply.protocol == 0 || reply.payload[0] == BatmanPacketType::OgmEcho.as_u8()
}

/// A per-frame receive record carries the header's fields, never a whole-struct
/// `Debug` of the packet. The struct dump pulled every wire type's `Debug` impl
/// into each board image, about 1 KB of flash per callsite (design 37 §5.1),
/// and the logging rule asks for metadata as fields anyway.
mod rx_trace_fields {
    use core::time::Duration;

    use tracing_test::traced_test;

    use super::*;

    fn rx(engine: &mut BatmanEngine<8>, src: u8, dst: u8, payload: Vec<u8>) {
        let frame = make_link_frame(src, dst, ETH_P_BATMAN, payload);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        engine.handle_rx(
            Duration::ZERO,
            parse_link_frame(&frame),
            None,
            &mut reply,
            &mut (),
        );
    }

    #[test]
    #[traced_test]
    fn an_ogm_is_logged_by_its_fields() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        rx(&mut engine, 2, 0xff, make_ogm(9, 4242, 200, 33));

        assert!(logs_contain("rx OGM"));
        assert!(logs_contain("seqno=4242"));
        assert!(logs_contain("tq=200"));
        assert!(logs_contain("ttl=33"));
        assert!(!logs_contain("BatmanOgmPacket"));
    }

    #[test]
    #[traced_test]
    fn a_broadcast_is_logged_by_its_fields() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        rx(&mut engine, 2, 0xff, make_broadcast(9, 4242, 33, b"inner"));

        assert!(logs_contain("rx broadcast"));
        assert!(logs_contain("seqno=4242"));
        assert!(logs_contain("ttl=33"));
        assert!(!logs_contain("BatmanBroadcastPacket"));
    }

    #[test]
    #[traced_test]
    fn a_unicast_is_logged_by_its_fields() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        rx(&mut engine, 2, 1, make_unicast(1, 33, b"data"));

        assert!(logs_contain("rx unicast"));
        assert!(logs_contain("ttl=33"));
        assert!(!logs_contain("BatmanUnicastPacket"));
    }

    #[test]
    #[traced_test]
    fn an_echo_is_logged_by_its_fields() {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let echo =
            super::echo_forwarding::make_echo(BatmanPacketType::EchoRequest, 1, 9, 33, 0, b"pad");
        rx(&mut engine, 2, 1, echo);

        assert!(logs_contain("rx echo packet"));
        assert!(logs_contain("seqno=7"));
        assert!(logs_contain("ttl=33"));
        assert!(!logs_contain("BatmanEchoPacket"));
    }
}

/// A malformed frame's drop goes through one cold `trace_drop` callsite per
/// module, with the reason as a field (design 37 §5.2, §8.1). Each distinct
/// `trace!` callsite costs a board image its own formatting code, so seven
/// field-free drop lines cost about 1.6 KB of flash where one costs about 230 B.
///
/// The record must still come from `batman::engine`, so that a
/// `batman::engine=trace` filter keeps selecting it, and must still say which
/// packet type was malformed.
mod cold_drop_trace {
    use core::time::Duration;

    use tracing_test::traced_test;

    use super::*;

    /// Feed the engine a frame that has a valid two-byte prefix (packet type
    /// and version) and nothing else, which every handler must reject as
    /// malformed.
    fn rx_truncated(ty: BatmanPacketType) {
        let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
        let frame = make_link_frame(2, 0xff, ETH_P_BATMAN, vec![ty as u8, BATMAN_VERSION]);
        let mut buf = [0u8; 256];
        let mut reply = LinkFrameDataMut::from(&mut buf[..]);
        let action = engine.handle_rx(
            Duration::ZERO,
            parse_link_frame(&frame),
            None,
            &mut reply,
            &mut (),
        );
        assert!(matches!(action, RoutingAction::Consumed));
    }

    /// `Keepalive` is not listed: its header is exactly the two-byte prefix
    /// `handle_rx` checks before dispatch, so its malformed branch cannot be
    /// reached from here. It goes through `trace_drop` all the same.
    #[test]
    #[traced_test]
    fn every_malformed_packet_type_is_dropped_through_one_callsite() {
        let cases = [
            (BatmanPacketType::Ogm, "malformed OGM"),
            (BatmanPacketType::OgmEcho, "malformed OGM echo"),
            (BatmanPacketType::Bcast, "malformed broadcast"),
            (BatmanPacketType::Unicast, "malformed unicast"),
            (BatmanPacketType::UnicastTracked, "malformed unicast"),
            (BatmanPacketType::DeliveryReport, "malformed unicast"),
            (BatmanPacketType::UnicastTrackedOpen, "malformed unicast"),
            (BatmanPacketType::DeliveryReportOpen, "malformed unicast"),
            (BatmanPacketType::Mcast, "malformed multicast"),
            (BatmanPacketType::EchoRequest, "malformed echo packet"),
        ];
        for (ty, _) in cases {
            rx_truncated(ty);
        }

        for (ty, reason) in cases {
            assert!(
                logs_contain(&format!("batman::engine: drop reason=\"{reason}\"")),
                "{ty:?}: no `drop` record with reason {reason:?}"
            );
        }
        // The per-site message form is gone, so the reason is never logged
        // twice in two shapes.
        assert!(!logs_contain("drop: malformed"));
    }
}
