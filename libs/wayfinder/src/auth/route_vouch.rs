//! Design 73 §4: a node whose next hop is refused asks a proven neighbour
//! whether it really gave a route up, and the neighbour vouches if it did not.
//!
//! The frames only. Both go under the pairwise trailer, which dispatch adds and
//! `strip_directed` checks before either reaches the router, so what arrives
//! here was sent by `frame.src` and is not a replay. *Whether* to ask, to
//! answer and what a vouch changes are the engine's
//! (`BatmanEngine::take_route_question`, `vouches`, `note_route_vouch`): this
//! module never decides a route.

use batman::RouteQuestion;
use batman::wire::BatmanPacketType;
use batman::wire::BatmanRouteQueryPacket;
use interfaces::frame::Mac;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BATMAN_VERSION;
use crate::ETH_P_BATMAN;
use crate::LinkFrameData;

/// Write `question` into `tx_buf` as a frame of `kind` (a
/// [`BatmanPacketType::RouteQuestion`] to the neighbour asked, or a
/// [`BatmanPacketType::RouteVouch`] back to the asker, `to`). `None` when
/// `tx_buf` is too small.
pub(crate) fn build<'tx>(
    kind: BatmanPacketType,
    to: Mac,
    question: &RouteQuestion,
    tx_buf: &'tx mut [u8],
) -> Option<LinkFrameData<'tx>> {
    let packet = BatmanRouteQueryPacket {
        packet_type: kind.as_u8(),
        version: BATMAN_VERSION,
        destination: question.destination,
        seqno: question.seqno.to_be(),
    };
    let len = core::mem::size_of::<BatmanRouteQueryPacket>();
    tx_buf.get_mut(..len)?.copy_from_slice(packet.as_bytes());
    Some(LinkFrameData {
        dst: to,
        protocol: ETH_P_BATMAN,
        payload: &tx_buf[..len],
    })
}

/// The destination and number a received question or vouch from `from` is
/// about, as a [`RouteQuestion`] naming `from`. `None` for a frame of another
/// version, or one that is not exactly a query: a longer one is not a format
/// this node knows, so it is refused rather than read in part.
pub(crate) fn parse(from: Mac, payload: &[u8]) -> Option<RouteQuestion> {
    let packet = BatmanRouteQueryPacket::read_from_bytes(payload).ok()?;
    if packet.version != BATMAN_VERSION {
        return None;
    }
    Some(RouteQuestion {
        neighbor: from,
        destination: packet.destination,
        seqno: u32::from_be(packet.seqno),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    #[test]
    fn a_question_reads_back_as_asked() {
        let q = RouteQuestion {
            neighbor: mac(3),
            destination: mac(9),
            seqno: 0x0102_0304,
        };
        let mut buf = [0u8; 32];
        let frame = build(BatmanPacketType::RouteQuestion, mac(3), &q, &mut buf).unwrap();
        assert_eq!(frame.dst, mac(3));
        assert_eq!(frame.payload.len(), 12);
        assert_eq!(frame.payload[0], BatmanPacketType::RouteQuestion.as_u8());
        assert_eq!(parse(mac(3), frame.payload), Some(q));
    }

    #[test]
    fn a_short_long_or_foreign_version_query_is_refused() {
        let q = RouteQuestion {
            neighbor: mac(3),
            destination: mac(9),
            seqno: 11,
        };
        let mut buf = [0u8; 32];
        let bytes = build(BatmanPacketType::RouteVouch, mac(1), &q, &mut buf)
            .unwrap()
            .payload
            .to_vec();
        assert_eq!(parse(mac(3), &bytes[..11]), None);
        assert_eq!(parse(mac(3), &[&bytes[..], &[0]].concat()), None);
        let mut other = bytes.clone();
        other[1] ^= 0xff;
        assert_eq!(parse(mac(3), &other), None);
    }

    #[test]
    fn a_small_buffer_builds_nothing() {
        let q = RouteQuestion {
            neighbor: mac(3),
            destination: mac(9),
            seqno: 11,
        };
        assert!(build(BatmanPacketType::RouteQuestion, mac(3), &q, &mut [0u8; 11]).is_none());
    }
}
