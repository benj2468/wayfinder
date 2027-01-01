//! A frame's traffic class (design 72 §3.1): how much it matters that it
//! arrives, read from the mark its application already sets.
//!
//! The table is fixed here and every node has the same one, so two relays never
//! treat one frame differently. To move a program to another class, change its
//! mark on its own host.

use batman::wire::BatmanBroadcastPacket;
use batman::wire::BatmanPacketType;
use batman::wire::BatmanUnicastPacket;
use batman::wire::BatmanUnicastTrackedOpenPacket;
use batman::wire::BatmanUnicastTrackedPacket;
use batman::wire::McastPacketView;
use core::mem::size_of;

/// How much it matters that a frame arrives, lowest first, so a link's lowest
/// class (`tx_priority_min`, design 72 §3.2) is a plain `>=` comparison.
///
/// In a link's config (`tx_priority_min`) it is written `bulk`, `normal` or
/// `urgent`. `control` is not a class of user data, so it does not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "alloc", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "alloc", serde(rename_all = "lowercase"))]
pub enum TrafficClass {
    /// Precedence 1 (DSCP CS1, AF11 to AF13) and DSCP LE: what may wait or be
    /// lost first, such as video marked so.
    Bulk,
    /// Everything not named elsewhere: all unmarked traffic, and mesh pings.
    Normal,
    /// Precedence 5 to 7 (DSCP 40 to 63), ARP and IPv6 neighbour discovery, this
    /// node's own certificate requests and replies, and renewals and delivery
    /// reports, own or relayed.
    Urgent,
    /// What this node makes or re-floods for routing: adverts and their echoes,
    /// keep-alives and next-hop proofs.
    #[cfg_attr(feature = "alloc", serde(skip))]
    Control,
}

/// What [`TrafficClass::of`] reads from a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classified {
    /// The frame's class, which a cap and the drop counts use.
    pub class: TrafficClass,
    /// The frame is sent whatever a link's lowest class: routing frames, ARP,
    /// IPv6 neighbour discovery and certificate requests and replies, which a
    /// command needs before it can be sent at all. The class alone cannot say
    /// this, because a relayed ARP request is normal like any other relayed
    /// broadcast (design 72 §3.2).
    pub always_passes: bool,
}

impl Classified {
    /// A routing frame this node makes or re-floods: control, and always sent.
    pub const CONTROL: Self = Self {
        class: TrafficClass::Control,
        always_passes: true,
    };
}

impl TrafficClass {
    /// The class of a user's Ethernet frame `frame`, before it is put in a
    /// mesh packet: what [`of`](Self::of) reads inside a unicast or multicast.
    pub fn of_user_frame(frame: &[u8]) -> Classified {
        let (class, always_passes) = Self::of_frame(Some(frame));
        Classified {
            class,
            always_passes,
        }
    }

    /// The class of an outgoing mesh packet, `payload` being the BATMAN packet
    /// from its type byte on. `relayed` is true when this node forwards the
    /// packet rather than sends its own.
    ///
    /// A relayed broadcast, certificate request or certificate reply carries no
    /// proof of who sent it, so it is at most [`Normal`](Self::Normal) whatever
    /// its mark: otherwise anyone without a certificate could take every urgent
    /// place (design 72 §3.1, §6). A packet too short to read is
    /// [`Normal`](Self::Normal).
    pub fn of(payload: &[u8], relayed: bool) -> Classified {
        use BatmanPacketType as T;
        let (class, always_passes) = match payload.first().copied().and_then(T::from_u8) {
            Some(T::Ogm | T::OgmEcho | T::Keepalive | T::NextHopChallenge | T::NextHopResponse) => {
                (Self::Control, true)
            }
            Some(T::RenewReq | T::RenewReply | T::DeliveryReport | T::DeliveryReportOpen) => {
                (Self::Urgent, false)
            }
            Some(T::CertReq | T::CertReply) => {
                (if relayed { Self::Normal } else { Self::Urgent }, true)
            }
            Some(T::EchoRequest | T::EchoReply) => (Self::Normal, false),
            Some(T::Unicast) => Self::of_frame(payload.get(size_of::<BatmanUnicastPacket>()..)),
            Some(T::UnicastTracked) => {
                Self::of_frame(payload.get(size_of::<BatmanUnicastTrackedPacket>()..))
            }
            Some(T::UnicastTrackedOpen) => {
                Self::of_frame(payload.get(size_of::<BatmanUnicastTrackedOpenPacket>()..))
            }
            Some(T::Mcast) => Self::of_frame(McastPacketView::parse(payload).map(|v| v.inner)),
            Some(T::Bcast) => {
                let (class, passes) =
                    Self::of_frame(payload.get(size_of::<BatmanBroadcastPacket>()..));
                (
                    if relayed {
                        class.min(Self::Normal)
                    } else {
                        class
                    },
                    passes,
                )
            }
            // As `link_may_tx` lets a type it does not know through today.
            None => (Self::Normal, true),
        };
        Classified {
            class,
            always_passes,
        }
    }

    /// The class of a user's Ethernet frame, and whether it always passes.
    fn of_frame(frame: Option<&[u8]>) -> (Self, bool) {
        const VLAN: u16 = 0x8100;
        const IPV4: u16 = 0x0800;
        const IPV6: u16 = 0x86dd;
        const ARP: u16 = 0x0806;
        const ICMPV6: u8 = 58;
        let normal = (Self::Normal, false);
        let Some(frame) = frame else { return normal };
        // Not an Ethernet frame: offset 12 holds part of a counter.
        if frame.starts_with(&interfaces::frame::SEALED_DATA_PREFIX) {
            return normal;
        }
        let be16 = |at: usize| {
            frame
                .get(at..at + 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]))
        };
        let Some(mut ethertype) = be16(12) else {
            return normal;
        };
        let mut l3 = 14;
        let mut pcp = 0;
        if ethertype == VLAN {
            let (Some(tci), Some(inner)) = (be16(14), be16(16)) else {
                return normal;
            };
            pcp = (tci >> 13) as u8;
            ethertype = inner;
            l3 = 18;
        }
        let ip = frame.get(l3..).unwrap_or(&[]);
        let dscp = match ethertype {
            ARP => return (Self::Urgent, true),
            IPV4 => ip.get(1).map(|b| b >> 2),
            IPV6 => {
                // IPv6 neighbour discovery: router and neighbour solicitation and
                // advertisement, and redirect.
                if ip.get(6) == Some(&ICMPV6) && matches!(ip.get(40), Some(133..=137)) {
                    return (Self::Urgent, true);
                }
                ip.get(..2).map(|b| (b[0] << 4 | b[1] >> 4) >> 2)
            }
            _ => None,
        };
        // A VLAN priority of 0 does not count: Linux writes it on every tag.
        let precedence = if pcp != 0 {
            pcp
        } else {
            dscp.unwrap_or(0) >> 3
        };
        let class = match precedence {
            5..=7 => Self::Urgent,
            1 => Self::Bulk,
            _ if pcp == 0 && dscp == Some(1) => Self::Bulk, // DSCP LE
            _ => Self::Normal,
        };
        (class, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mac;
    use TrafficClass::*;
    use batman::wire::BATMAN_VERSION;
    use batman::wire::BatmanBroadcastPacket;
    use batman::wire::BatmanPacketType;
    use batman::wire::BatmanUnicastPacket;
    use batman::wire::BatmanUnicastTrackedOpenPacket;
    use batman::wire::BatmanUnicastTrackedPacket;
    use batman::wire::McastAuthForm;
    use batman::wire::write_mcast;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, n])
    }

    /// An Ethernet frame of `ethertype` carrying `body`.
    fn eth(ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    /// The same frame with an 802.1Q tag of priority `pcp` (VLAN ID 7).
    fn tagged(pcp: u8, ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut inner = (u16::from(pcp) << 13 | 7).to_be_bytes().to_vec();
        inner.extend_from_slice(&ethertype.to_be_bytes());
        inner.extend_from_slice(body);
        eth(0x8100, &inner)
    }

    fn ipv4(dscp: u8) -> Vec<u8> {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[1] = dscp << 2 | 0b01; // ECN bits must not be read as DSCP
        h[9] = 17;
        h
    }

    fn ipv6(dscp: u8, next_header: u8, icmp_type: u8) -> Vec<u8> {
        let tc = dscp << 2 | 0b10;
        let mut h = vec![0u8; 48];
        h[0] = 0x60 | tc >> 4;
        h[1] = tc << 4 | 0x0a; // the flow label's top bits must not leak in
        h[6] = next_header;
        h[40] = icmp_type;
        h
    }

    /// A sealed data message carries no MACs, so the bytes where a frame has
    /// its EtherType are ciphertext or a counter, and must not be read as one.
    #[test]
    fn a_sealed_data_message_is_normal() {
        let mut sealed = interfaces::frame::SEALED_DATA_PREFIX.to_vec();
        sealed.resize(64, 0);
        sealed[12..14].copy_from_slice(&[0x08, 0x06]); // reads as ARP
        let got = TrafficClass::of_user_frame(&sealed);
        assert_eq!((got.class, got.always_passes), (Normal, false));
    }

    fn with_header(header: &[u8], inner: &[u8]) -> Vec<u8> {
        [header, inner].concat()
    }

    fn unicast(inner: &[u8]) -> Vec<u8> {
        let h = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(2),
        };
        with_header(h.as_bytes(), inner)
    }

    fn tracked(inner: &[u8]) -> Vec<u8> {
        let mut h = BatmanUnicastTrackedPacket::new_zeroed();
        h.packet_type = BatmanPacketType::UnicastTracked.as_u8();
        with_header(h.as_bytes(), inner)
    }

    fn tracked_open(inner: &[u8]) -> Vec<u8> {
        let mut h = BatmanUnicastTrackedOpenPacket::new_zeroed();
        h.packet_type = BatmanPacketType::UnicastTrackedOpen.as_u8();
        with_header(h.as_bytes(), inner)
    }

    fn bcast(inner: &[u8]) -> Vec<u8> {
        let h = BatmanBroadcastPacket {
            packet_type: BatmanPacketType::Bcast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            seqno: 1u32.to_be(),
            orig: mac(1),
        };
        with_header(h.as_bytes(), inner)
    }

    fn mcast(inner: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 256];
        let n = write_mcast(50, McastAuthForm::Tag, &[mac(2), mac(3)], inner, &mut out).unwrap();
        out.truncate(n);
        out
    }

    /// A bare packet of type `t`, with a body long enough for its header.
    fn bare(t: BatmanPacketType) -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[0] = t.as_u8();
        p
    }

    fn class(payload: &[u8], relayed: bool) -> TrafficClass {
        TrafficClass::of(payload, relayed).class
    }

    fn passes(payload: &[u8], relayed: bool) -> bool {
        TrafficClass::of(payload, relayed).always_passes
    }

    /// Design 72 §3.1's table, one row per DSCP value.
    fn dscp_class(dscp: u8) -> TrafficClass {
        match dscp {
            40..=63 => Urgent,
            16..=39 => Normal,
            8..=15 | 1 => Bulk,
            _ => Normal,
        }
    }

    #[test]
    fn every_dscp_value_maps_by_the_table_over_ipv4_and_ipv6() {
        for dscp in 0..64 {
            let want = dscp_class(dscp);
            let v4 = unicast(&eth(0x0800, &ipv4(dscp)));
            let v6 = unicast(&eth(0x86dd, &ipv6(dscp, 17, 0)));
            assert_eq!(class(&v4, false), want, "ipv4 dscp {dscp}");
            assert_eq!(class(&v6, false), want, "ipv6 dscp {dscp}");
            assert!(!passes(&v4, false), "ipv4 dscp {dscp}");
        }
    }

    #[test]
    fn every_vlan_priority_maps_by_the_table_and_zero_falls_back_to_the_dscp() {
        let want = [Normal, Bulk, Normal, Normal, Normal, Urgent, Urgent, Urgent];
        for pcp in 1..8u8 {
            // An unmarked IP frame inside, so only the tag can give the class.
            let f = unicast(&tagged(pcp, 0x0800, &ipv4(0)));
            assert_eq!(class(&f, false), want[pcp as usize], "pcp {pcp}");
            // The tag outranks the DSCP when it is not 0.
            let f = unicast(&tagged(pcp, 0x0800, &ipv4(46)));
            assert_eq!(class(&f, false), want[pcp as usize], "pcp {pcp} over ef");
        }
        // Linux writes priority 0 on every tag, so 0 means "read the DSCP".
        assert_eq!(
            class(&unicast(&tagged(0, 0x0800, &ipv4(46))), false),
            Urgent
        );
        assert_eq!(
            class(&unicast(&tagged(0, 0x86dd, &ipv6(8, 17, 0))), false),
            Bulk
        );
        assert_eq!(class(&unicast(&tagged(0, 0x0800, &ipv4(0))), false), Normal);
    }

    #[test]
    fn arp_and_neighbour_discovery_are_urgent_and_always_pass() {
        let arp = eth(0x0806, &[0u8; 28]);
        assert_eq!(
            TrafficClass::of(&unicast(&arp), false),
            Classified {
                class: Urgent,
                always_passes: true,
            }
        );
        assert_eq!(
            class(&unicast(&tagged(0, 0x0806, &[0u8; 28])), false),
            Urgent
        );
        for icmp_type in 133..=137 {
            let nd = unicast(&eth(0x86dd, &ipv6(0, 58, icmp_type)));
            assert_eq!(class(&nd, false), Urgent, "icmpv6 type {icmp_type}");
            assert!(passes(&nd, false), "icmpv6 type {icmp_type}");
        }
        // An echo request is ICMPv6 but not neighbour discovery.
        let ping6 = unicast(&eth(0x86dd, &ipv6(0, 58, 128)));
        assert_eq!(
            TrafficClass::of(&ping6, false),
            Classified {
                class: Normal,
                always_passes: false,
            }
        );
    }

    #[test]
    fn every_data_packet_type_reads_the_frame_it_carries() {
        let ef = eth(0x0800, &ipv4(46));
        let cs1 = eth(0x0800, &ipv4(8));
        for wrap in [unicast, tracked, tracked_open, mcast, bcast] {
            assert_eq!(class(&wrap(&ef), false), Urgent);
            assert_eq!(class(&wrap(&cs1), false), Bulk);
        }
        // A unicast and a multicast carry a hop tag, so a relay keeps their mark.
        for wrap in [unicast, tracked, tracked_open, mcast] {
            assert_eq!(class(&wrap(&ef), true), Urgent);
        }
    }

    #[test]
    fn a_relayed_broadcast_is_at_most_normal_whatever_its_mark() {
        // Forged or not, nothing proves who sent it (design 72 §3.1, §6).
        assert_eq!(class(&bcast(&eth(0x0800, &ipv4(46))), true), Normal);
        assert_eq!(class(&bcast(&tagged(7, 0x0800, &ipv4(0))), true), Normal);
        assert_eq!(class(&bcast(&eth(0x0800, &ipv4(8))), true), Bulk);
        // A relayed ARP request is normal, but still passes a link set to urgent.
        let arp = bcast(&eth(0x0806, &[0u8; 28]));
        assert_eq!(
            TrafficClass::of(&arp, true),
            Classified {
                class: Normal,
                always_passes: true,
            }
        );
        assert_eq!(class(&arp, false), Urgent);
    }

    #[test]
    fn certificate_frames_are_urgent_only_from_this_node_and_always_pass() {
        for t in [BatmanPacketType::CertReq, BatmanPacketType::CertReply] {
            let p = bare(t);
            assert_eq!(
                TrafficClass::of(&p, false),
                Classified {
                    class: Urgent,
                    always_passes: true,
                },
                "own {t:?}"
            );
            assert_eq!(
                TrafficClass::of(&p, true),
                Classified {
                    class: Normal,
                    always_passes: true,
                },
                "relayed {t:?}"
            );
        }
    }

    #[test]
    fn routing_frames_are_control_and_always_pass() {
        for t in [
            BatmanPacketType::Ogm,
            BatmanPacketType::OgmEcho,
            BatmanPacketType::Keepalive,
            BatmanPacketType::NextHopChallenge,
            BatmanPacketType::NextHopResponse,
        ] {
            for relayed in [false, true] {
                assert_eq!(
                    TrafficClass::of(&bare(t), relayed),
                    Classified {
                        class: Control,
                        always_passes: true,
                    },
                    "{t:?} relayed={relayed}"
                );
            }
        }
    }

    #[test]
    fn renewals_and_delivery_reports_are_urgent_own_or_relayed() {
        for t in [
            BatmanPacketType::RenewReq,
            BatmanPacketType::RenewReply,
            BatmanPacketType::DeliveryReport,
            BatmanPacketType::DeliveryReportOpen,
        ] {
            for relayed in [false, true] {
                assert_eq!(
                    TrafficClass::of(&bare(t), relayed),
                    Classified {
                        class: Urgent,
                        always_passes: false,
                    },
                    "{t:?} relayed={relayed}"
                );
            }
        }
    }

    #[test]
    fn mesh_pings_are_normal() {
        for t in [BatmanPacketType::EchoRequest, BatmanPacketType::EchoReply] {
            assert_eq!(class(&bare(t), false), Normal, "{t:?}");
            assert!(!passes(&bare(t), false), "{t:?}");
        }
    }

    #[test]
    fn a_packet_too_short_to_read_is_normal_and_never_panics() {
        let full = unicast(&tagged(0, 0x86dd, &ipv6(46, 58, 135)));
        for len in 0..full.len() {
            let c = TrafficClass::of(&full[..len], false);
            assert!(c.class <= Urgent, "len {len}");
        }
        assert_eq!(class(&[], false), Normal);
        assert_eq!(class(&unicast(&[]), false), Normal);
        // A truncated IPv4 header past its DSCP byte still reads it.
        assert_eq!(class(&unicast(&eth(0x0800, &ipv4(46)[..2])), false), Urgent);
        // A multicast whose destination list overruns the frame.
        let mut m = mcast(&eth(0x0800, &ipv4(46)));
        m[3] = 200;
        assert_eq!(class(&m, false), Normal);
    }

    #[test]
    fn an_unknown_packet_type_is_normal_and_passes_as_today() {
        // link_may_tx lets a type it does not know through; the class keeps that.
        assert_eq!(
            TrafficClass::of(&[0xee, 0, 0, 0], false),
            Classified {
                class: Normal,
                always_passes: true,
            }
        );
    }

    #[test]
    fn classes_order_from_bulk_to_control() {
        assert!(Bulk < Normal && Normal < Urgent && Urgent < Control);
    }
}
