//! Paths whose TQ has run out, ranked by how far their OGM has come (design 66).

use core::time::Duration;

use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use interfaces::time::Millis;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::KeepAliveStats;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::ETH_P_BATMAN;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

const DEST: u8 = 9;
const NOW: Duration = Duration::from_secs(12);

/// What a neighbour's copy says of `DEST`: `(seqno, tq, ttl)`.
type Copy = (u32, u8, u8);

/// One node hearing `DEST` only through its neighbours.
struct Node(BatmanEngine<16>);

impl Node {
    fn new() -> Self {
        Self(crate::two_way(BatmanEngine::new(mac(1))))
    }

    /// Hear `via`'s copy, and return the re-flood it caused.
    fn hear(&mut self, via: u8, (seqno, tq, ttl): Copy) -> Option<Vec<u8>> {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(DEST),
            reserved: 0,
            tq,
            tvlv_len: 0,
        };
        let mut data = Mac::BROADCAST.0.to_vec();
        data.extend_from_slice(&mac(via).0);
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(ogm.as_bytes());
        let frame = LinkFrame::ref_from_prefix(&data).unwrap().0;
        let mut out = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut out[..]).into();
        self.0.handle_rx(NOW, frame, None, &mut reply, &mut ());
        let sent = reply.payload.to_vec();
        let (ogm, _) = BatmanOgmPacket::read_from_prefix(&sent).unwrap();
        let len = size_of::<BatmanOgmPacket>() + usize::from(u16::from_be(ogm.tvlv_len));
        (ogm.packet_type == BatmanPacketType::Ogm.as_u8()).then(|| sent[..len].to_vec())
    }

    /// `hear`, with the re-flood leaving at once.
    fn hear_and_reflood(&mut self, via: u8, copy: Copy) -> Option<(u8, u8)> {
        let sent = self.hear(via, copy)?;
        self.0.note_reflooded(NOW, &sent);
        Some(tq_ttl(&sent))
    }

    /// Hold `held` as the router does, then write it as it leaves.
    fn refresh(&self, held: &[u8]) -> Option<(u8, u8)> {
        let mut out = [0u8; 256];
        let len = self.0.refresh_reflood(NOW, held, &mut out)?;
        Some(tq_ttl(&out[..len]))
    }

    fn next_hop(&self) -> Option<Mac> {
        self.0.next_hop(NOW, mac(DEST))
    }
}

fn tq_ttl(ogm: &[u8]) -> (u8, u8) {
    let (ogm, _) = BatmanOgmPacket::read_from_prefix(ogm).unwrap();
    (ogm.tq, ogm.ttl)
}

#[test]
fn of_two_paths_at_zero_the_shorter_wins() {
    let mut node = Node::new();
    node.hear(2, (1, 0, 20));
    node.hear(3, (1, 0, 21));
    assert_eq!(
        node.next_hop(),
        Some(mac(3)),
        "the later arrival is shorter"
    );

    let mut node = Node::new();
    node.hear(2, (1, 0, 21));
    node.hear(3, (1, 0, 20));
    assert_eq!(
        node.next_hop(),
        Some(mac(2)),
        "the earlier arrival is shorter"
    );
}

#[test]
fn with_tq_left_the_hop_count_changes_nothing() {
    let mut node = Node::new();
    node.hear(2, (1, 40, 20));
    node.hear(3, (1, 40, 45));
    assert_eq!(node.next_hop(), Some(mac(2)), "a tie keeps the next hop");
    node.hear(4, (1, 41, 5));
    assert_eq!(
        node.next_hop(),
        Some(mac(4)),
        "one more TQ outranks any TTL"
    );
}

#[test]
fn any_tq_beats_a_short_path_at_zero() {
    let mut node = Node::new();
    node.hear(2, (1, 0, 45));
    node.hear(3, (1, 11, 5));
    assert_eq!(node.next_hop(), Some(mac(3)));
}

/// 2 first offers TTL 20, so this node re-floods 19.
#[test]
fn after_a_reflood_at_zero_only_a_shorter_offer_is_taken() {
    let moves_to_3 = |copy: Copy| {
        let mut node = Node::new();
        // 2 is the next hop when it re-floods, and its later copy has come
        // further, so 3 ranks above it either way.
        node.hear_and_reflood(2, (1, 0, 20));
        assert_eq!(node.hear_and_reflood(2, (5, 0, 20)), Some((0, 19)));
        node.hear(3, copy);
        node.hear(2, (5, 0, 10));
        node.next_hop() == Some(mac(3))
    };
    assert!(moves_to_3((5, 0, 20)), "it offered more than this node did");
    assert!(!moves_to_3((5, 0, 19)), "it may route through this node");
    assert!(!moves_to_3((5, 0, 18)));
    assert!(
        !moves_to_3((4, 0, 30)),
        "an older number says nothing of now"
    );
}

#[test]
fn after_a_reflood_with_tq_left_an_offer_at_zero_is_not_taken() {
    let mut node = Node::new();
    assert_eq!(node.hear_and_reflood(2, (1, 20, 20)), Some((10, 19)));
    node.hear(3, (1, 0, 45));
    node.hear(2, (1, 0, 10));
    assert_eq!(node.next_hop(), Some(mac(2)));
}

/// One re-flood per interface. Neighbours on the first still hold its TTL.
#[test]
fn a_second_interfaces_lower_ttl_does_not_loosen_the_first() {
    let mut node = Node::new();
    let mut sent = node.hear(2, (1, 0, 30)).unwrap();
    node.0.note_reflooded(NOW, &sent);
    sent[2] = 20;
    node.0.note_reflooded(NOW, &sent);
    node.hear(3, (1, 0, 25));
    node.hear(2, (1, 0, 10));
    assert_eq!(
        node.next_hop(),
        Some(mac(2)),
        "3 may route through this node"
    );
}

/// The bound is on one number. The next one starts free.
#[test]
fn a_new_number_forgets_the_ttl_advertised() {
    let mut node = Node::new();
    node.hear_and_reflood(2, (1, 0, 40));
    node.hear_and_reflood(2, (2, 0, 20));
    node.hear(3, (2, 0, 21));
    assert_eq!(node.next_hop(), Some(mac(3)));
}

/// A node whose next hop is 2, and which hears 4 but ranks it last, because 4
/// has missed its keep-alives.
fn node_hearing_a_failing_neighbour(ttl: u8) -> Node {
    let mut node = Node::new();
    let silent = KeepAliveStats {
        last_heard: Millis::from_duration(Duration::ZERO),
        interval_estimate_ms: 100,
    };
    node.0.keepalive.insert(mac(4), silent).unwrap();
    node.hear(2, (1, 0, ttl));
    assert!(node.0.keepalive_missed(NOW, mac(4)));
    assert_eq!(node.next_hop(), Some(mac(2)));
    node
}

/// Design 66 §4: 4's copy arrives first and has come a short way, over a link
/// this node will not use. Its TTL would say this node is close, and a neighbour
/// of 2's would route back through here.
#[test]
fn a_first_copy_from_a_failing_neighbour_does_not_lend_its_ttl() {
    let mut node = node_hearing_a_failing_neighbour(20);
    assert_eq!(node.hear_and_reflood(4, (2, 0, 45)), Some((0, 19)));
}

/// The loop that TTL would close: this node routes through a neighbour that
/// routes through `upstream`, which hears this node.
#[test]
fn a_node_upstream_does_not_route_back_through_the_reflooder() {
    let mut upstream = Node::new();
    upstream.hear_and_reflood(3, (1, 0, 22));
    assert_eq!(upstream.hear_and_reflood(3, (2, 0, 22)), Some((0, 21)));

    // Two hops on, this node's own path has a TTL of 20.
    let mut node = node_hearing_a_failing_neighbour(20);
    let (tq, ttl) = node.hear_and_reflood(4, (2, 0, 45)).unwrap();

    upstream.hear(5, (2, tq, ttl));
    upstream.hear(3, (2, 0, 10));
    assert_eq!(upstream.next_hop(), Some(mac(3)));
}

#[test]
fn a_held_reflood_is_capped_when_it_leaves() {
    let mut node = Node::new();
    let held = node.hear(2, (1, 11, 45)).unwrap();
    assert_eq!(tq_ttl(&held), (1, 44));
    // While it waits, 2's route gets worse and longer.
    node.hear(2, (1, 0, 20));
    assert_eq!(node.refresh(&held), Some((0, 19)));
}

#[test]
fn with_tq_left_a_refloods_ttl_is_the_copys() {
    let mut node = Node::new();
    node.hear(2, (1, 100, 20));
    let held = node.hear(4, (2, 50, 45)).unwrap();
    assert_eq!(node.next_hop(), Some(mac(2)));
    assert_eq!(tq_ttl(&held), (40, 44));
    assert_eq!(node.refresh(&held), Some((40, 44)));
}

/// Capped to nothing, it is spent: the same as a copy with a TTL of 1.
#[test]
fn a_reflood_capped_to_no_ttl_is_not_sent() {
    let mut node = node_hearing_a_failing_neighbour(1);
    assert_eq!(node.hear(4, (2, 0, 45)), None);

    let mut node = Node::new();
    let held = node.hear(2, (1, 0, 45)).unwrap();
    node.hear(2, (1, 0, 1));
    assert_eq!(node.refresh(&held), None);
}
