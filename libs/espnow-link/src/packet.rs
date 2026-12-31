//! The bytes on the air: a two-byte tag, then the mesh frame.

use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameData;
use interfaces::frame::Mac;
use interfaces::link::LinkError;
use wayfinder_link_utils::Framing;
use wayfinder_link_utils::decode_frame;

/// First byte of every packet: `'W'`.
const MAGIC: u8 = 0x57;

/// The format this crate speaks. A receiver drops any other version rather
/// than guess at it, so a change ships as "accept both, send the old one"
/// before anything sends the new one.
const VERSION: u8 = 0x01;

/// Reserved for the bring-up probe ([`probe`]). Never a format.
const PROBE_VERSION: u8 = 0xFF;

/// Bytes of `[magic][version]` ahead of the mesh frame.
pub(crate) const TAG_LEN: usize = 2;

/// Largest mesh frame (`[dst][src][protocol][payload]`) this link carries.
///
/// The ESP boards' capacity profile's `max_frame_len`, and a board asserts the
/// two agree: below it, the link would refuse frames the router considers
/// legal. An ESP-NOW v2 frame has room for 1470 bytes, so raising this costs
/// RAM and nothing else.
pub const MAX_FRAME_LEN: usize = 512;

/// Largest payload handed to ESP-NOW: the tag and a [`MAX_FRAME_LEN`] frame.
pub const MAX_PACKET_LEN: usize = TAG_LEN + MAX_FRAME_LEN;

/// Nothing is fragmented, so a "fragment" is the whole frame.
type Whole = Framing<MAX_FRAME_LEN, MAX_FRAME_LEN>;

/// Why a received ESP-NOW payload is not a mesh frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// No wayfinder magic: some other ESP-NOW user on this channel.
    Foreign,
    /// The magic, then a version this build does not speak.
    UnknownVersion(u8),
    /// Tagged as ours, but too short for a frame header or longer than
    /// [`MAX_PACKET_LEN`].
    Malformed,
    /// The frame's `src` is not the address the radio received it from. Not a
    /// security check, since a forger sets both. It catches an honest node
    /// whose station address is not its mesh address, which unicast replies
    /// could never reach.
    SrcMismatch,
}

/// Parse one received ESP-NOW payload, sent from radio address `src`.
///
/// Total over arbitrary input: this is the first code a stranger's bytes
/// reach.
pub fn decode_packet(src: [u8; 6], bytes: &[u8]) -> Result<&LinkFrame, DropReason> {
    let frame = match bytes {
        [MAGIC, VERSION, frame @ ..] => frame,
        [MAGIC, version, ..] => return Err(DropReason::UnknownVersion(*version)),
        [MAGIC] => return Err(DropReason::Malformed),
        _ => return Err(DropReason::Foreign),
    };
    if frame.len() > MAX_FRAME_LEN {
        return Err(DropReason::Malformed);
    }
    let frame = decode_frame(frame).map_err(|_| DropReason::Malformed)?;
    if frame.src.0 != src {
        return Err(DropReason::SrcMismatch);
    }
    Ok(frame)
}

/// Write the packet for `data` sent by `origin` into `out`, returning its
/// length.
///
/// [`LinkError::BufferFull`] if the frame exceeds [`MAX_FRAME_LEN`]. Never
/// truncates.
pub(crate) fn encode_packet(
    origin: Mac,
    data: &LinkFrameData<'_>,
    out: &mut [u8; MAX_PACKET_LEN],
) -> Result<usize, LinkError> {
    let frame_len = Whole::assemble_frame(origin, data, &mut out[TAG_LEN..])?;
    out[..TAG_LEN].copy_from_slice(&[MAGIC, VERSION]);
    Ok(TAG_LEN + frame_len)
}

/// Fill `out` with the bring-up probe: a full-length packet every receiver
/// drops as an unknown version, logging the length that arrived.
pub(crate) fn probe(out: &mut [u8; MAX_PACKET_LEN]) {
    out.fill(0);
    out[..TAG_LEN].copy_from_slice(&[MAGIC, PROBE_VERSION]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder_link_utils::LINK_HEADER_LEN;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn packet(from: Mac, payload: &[u8]) -> Vec<u8> {
        let mut out = [0u8; MAX_PACKET_LEN];
        let data = LinkFrameData {
            dst: mac(2),
            protocol: 0x4305,
            payload,
        };
        let n = encode_packet(from, &data, &mut out).unwrap();
        out[..n].to_vec()
    }

    /// The wire bytes, literally: another build has to agree with these.
    #[test]
    fn a_packet_is_the_tag_then_the_link_frame() {
        assert_eq!(
            packet(mac(1), &[0xde, 0xad]),
            [
                0x57, 0x01, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0x43, 0x05, 0xde, 0xad
            ]
        );
    }

    #[test]
    fn a_packet_round_trips() {
        for payload in [&[][..], &[7], &[0xA5; MAX_FRAME_LEN - LINK_HEADER_LEN]] {
            let bytes = packet(mac(1), payload);
            let frame = decode_packet(mac(1).0, &bytes).unwrap();
            assert_eq!(frame.dst, mac(2));
            assert_eq!(frame.src, mac(1));
            assert_eq!(frame.protocol.get(), 0x4305);
            assert_eq!(&frame.payload, payload);
        }
    }

    #[test]
    fn an_oversized_frame_is_refused_not_truncated() {
        let payload = [0u8; MAX_FRAME_LEN - LINK_HEADER_LEN + 1];
        let data = LinkFrameData {
            dst: mac(2),
            protocol: 0x4305,
            payload: &payload,
        };
        assert!(matches!(
            encode_packet(mac(1), &data, &mut [0; MAX_PACKET_LEN]),
            Err(LinkError::BufferFull)
        ));
    }

    #[test]
    fn each_way_of_not_being_a_mesh_frame_has_its_reason() {
        let good = packet(mac(1), b"hi");
        let drop = |bytes: &[u8]| decode_packet(mac(1).0, bytes).err().unwrap();

        assert_eq!(drop(&[]), DropReason::Foreign);
        assert_eq!(drop(b"hello from a doorbell"), DropReason::Foreign);
        assert_eq!(drop(&[MAGIC]), DropReason::Malformed);
        assert_eq!(
            drop(&good[..TAG_LEN + LINK_HEADER_LEN - 1]),
            DropReason::Malformed
        );

        let mut v2 = good.clone();
        v2[1] = 2;
        assert_eq!(drop(&v2), DropReason::UnknownVersion(2));

        let mut long = good.clone();
        long.resize(MAX_PACKET_LEN + 1, 0);
        assert_eq!(drop(&long), DropReason::Malformed);

        assert_eq!(
            decode_packet(mac(9).0, &good).err().unwrap(),
            DropReason::SrcMismatch
        );
    }

    /// The probe has to be full length, or it does not show that the radio
    /// carries a v2 frame, and it has to be dropped by every receiver.
    #[test]
    fn the_probe_is_full_length_and_never_a_frame() {
        let mut out = [0u8; MAX_PACKET_LEN];
        probe(&mut out);
        assert_eq!(
            decode_packet(mac(1).0, &out).err().unwrap(),
            DropReason::UnknownVersion(PROBE_VERSION)
        );
    }
}
