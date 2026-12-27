//! Fuzz `BatmanEngine::handle_rx`, where every BATMAN frame a node hears is
//! dispatched by its type byte: headers of every type, at every length, on an
//! engine that has a route to relay along.
//!
//! Each input is a BATMAN packet. It is tried twice, as it is and addressed to
//! the node there is a route to, so that the relay path is reached without the
//! fuzzer having to guess a version and an address.
#![no_main]

use std::time::Duration;

use batman::BatmanEngine;
use batman::wire::BATMAN_VERSION;
use batman::wire::BatmanOgmPacket;
use batman::wire::BatmanPacketType;
use batman::wire::BatmanUnicastPacket;
use batman::wire::ETH_P_BATMAN;
use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use libfuzzer_sys::fuzz_target;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

type Engine = BatmanEngine<4, 2, 4, 2>;

const NOW: Duration = Duration::from_secs(1);
const SELF: Mac = Mac([2, 0, 0, 0, 0, 1]);
const NEIGHBOR: Mac = Mac([2, 0, 0, 0, 0, 2]);
/// Who hands over the packets to relay: never `NEIGHBOR`, because a relay does
/// not send a packet back to the neighbour it came from.
const UPSTREAM: Mac = Mac([2, 0, 0, 0, 0, 3]);

/// Big enough to relay any input, whose length libFuzzer caps at 4096.
const REPLY_LEN: usize = 8192;

/// Offset of the hop limit in every packet a node relays by destination.
const TTL: usize = std::mem::offset_of!(BatmanUnicastPacket, ttl);
/// Offset of the destination in the same packets.
const DEST: usize = std::mem::offset_of!(BatmanUnicastPacket, dest);

fn link_frame(from: Mac, packet: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + packet.len());
    frame.extend_from_slice(&SELF.0);
    frame.extend_from_slice(&from.0);
    frame.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    frame.extend_from_slice(packet);
    frame
}

/// Hand `packet` to `engine` as sent by `from`, returning what it wrote to send, if anything.
fn receive(engine: &mut Engine, from: Mac, packet: &[u8]) -> Option<Vec<u8>> {
    let bytes = link_frame(from, packet);
    let frame = LinkFrame::ref_from_bytes(&bytes).expect("a whole link header");
    let mut buf = vec![0u8; REPLY_LEN];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    engine.handle_rx(NOW, frame, None, &mut reply, &mut ());
    (reply.protocol != 0).then(|| reply.payload.to_vec())
}

/// An engine that has heard its neighbour, and knows the neighbour hears it.
fn engine() -> Engine {
    let mut engine = Engine::new(SELF);
    engine.note_exempt(NEIGHBOR, 0);
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: 1u32.to_be(),
        orig: NEIGHBOR,
        reserved: 0,
        tq: 255,
        tvlv_len: 0,
    };
    receive(&mut engine, NEIGHBOR, ogm.as_bytes());
    assert_eq!(engine.next_hop(NOW, NEIGHBOR), Some(NEIGHBOR));
    engine
}

fuzz_target!(|packet: &[u8]| {
    receive(&mut engine(), NEIGHBOR, packet);

    if packet.len() < DEST + 6 {
        return;
    }
    let mut routed = packet.to_vec();
    routed[1] = BATMAN_VERSION;
    routed[DEST..DEST + 6].copy_from_slice(&NEIGHBOR.0);
    let sent = receive(&mut engine(), UPSTREAM, &routed);

    // The types a relay passes on untouched but for the hop limit, and the
    // least each one can be.
    let header_len = match BatmanPacketType::from_u8(routed[0]) {
        Some(BatmanPacketType::Unicast) => 9,
        Some(BatmanPacketType::UnicastTracked) => 31,
        Some(BatmanPacketType::UnicastTrackedOpen) => 23,
        Some(BatmanPacketType::DeliveryReport) => 47,
        Some(BatmanPacketType::DeliveryReportOpen) => 31,
        _ => return,
    };
    let relayable = routed.len() >= header_len && routed[TTL] > 1;
    assert_eq!(sent.is_some(), relayable);
    if let Some(sent) = sent {
        routed[TTL] -= 1;
        assert_eq!(sent[..routed.len()], routed[..]);
    }
});
