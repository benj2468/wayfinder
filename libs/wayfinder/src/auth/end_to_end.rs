//! The end-to-end tags of design 46: one over a tracked data frame, made by the
//! flow's source, and one over a delivery report, made by its destination.
//!
//! They answer a different question from the directed trailer in `pairwise.rs`.
//! That one is remade at every hop under the two neighbours' key, so a captured
//! relay re-signs whatever it did to the payload. These are made once, under the
//! key the two *endpoints* share, so no relay between them can make one.
//!
//! Both are [`frame_tag`]s. The counter is `(epoch << 32) | seqno`, which the
//! source never repeats (design 46 §3.1). The context names the role and both
//! ends, sender first: the pairwise key is the same in both directions, so
//! without the ends a tag could be sent back to the node that made it.

use super::*;
use batman::wire::BATMAN_VERSION;
use wayfinder_auth::verify_frame_tag_prefix;

/// Length in bytes of the tag a tracked data frame carries: a [`frame_tag`] cut
/// to its first 8 bytes.
///
/// Shorter than a report's full [`TAG_LEN`] because it rides every frame, and
/// no shorter because one forged frame can hold a false "lost" against an honest
/// neighbour until the certificates change (design 46 §3.1).
pub const DATA_TAG_LEN: usize = 8;

/// Context prefix of a data tag. If a second tagged packet type ever takes this
/// role, the type byte has to join the context.
const DATA_DOMAIN: &[u8; 5] = b"wf-dt";
/// Context prefix of a report tag.
const REPORT_DOMAIN: &[u8; 5] = b"wf-dr";
/// `domain ‖ version ‖ sender ‖ receiver`.
const CONTEXT_LEN: usize = 5 + 1 + 6 + 6;

/// What checking an end-to-end tag found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndToEndVerdict {
    /// The named sender made this tag, over exactly these fields.
    Verified,
    /// The tag does not match: a forgery, or a frame changed on the way.
    BadTag,
    /// No live key is held for the sender, so nothing was checked. Kept apart
    /// from [`BadTag`](Self::BadTag) because it points at a full key cache or a
    /// peer not heard yet, not at an attack.
    NoKey,
}

impl EndToEndVerdict {
    /// The verdict of a tag comparison that was made.
    fn from_match(matches: bool) -> Self {
        if matches {
            Self::Verified
        } else {
            Self::BadTag
        }
    }
}

/// The context both tags bind: the role, and who sent the frame to whom.
fn context(domain: &[u8; 5], sender: Mac, receiver: Mac) -> [u8; CONTEXT_LEN] {
    let mut out = [0u8; CONTEXT_LEN];
    out[..5].copy_from_slice(domain);
    out[5] = BATMAN_VERSION;
    out[6..12].copy_from_slice(&sender.0);
    out[12..].copy_from_slice(&receiver.0);
    out
}

/// The counter both tags bind. `seqno` is a report's `highest`.
fn counter(epoch: u32, seqno: u32) -> u64 {
    (u64::from(epoch) << 32) | u64::from(seqno)
}

/// The tag a data frame from `source` to `destination` carries.
fn data_tag(
    key: &[u8; 32],
    source: Mac,
    destination: Mac,
    epoch: u32,
    seqno: u32,
    payload: &[u8],
) -> [u8; DATA_TAG_LEN] {
    let context = context(DATA_DOMAIN, source, destination);
    let full = frame_tag(key, counter(epoch, seqno), &context, payload);
    let mut tag = [0u8; DATA_TAG_LEN];
    tag.copy_from_slice(&full[..DATA_TAG_LEN]);
    tag
}

/// The tag a report from `reporter` to `source` carries.
fn report_tag(
    key: &[u8; 32],
    reporter: Mac,
    source: Mac,
    epoch: u32,
    highest: u32,
    bitmap: u64,
) -> [u8; TAG_LEN] {
    let context = context(REPORT_DOMAIN, reporter, source);
    frame_tag(
        key,
        counter(epoch, highest),
        &context,
        &bitmap.to_be_bytes(),
    )
}

impl<
    const MAX_NEIGHBOR_KEYS: usize,
    const MAX_REVOKED: usize,
    const MAX_IN_FLIGHT_CERT_REQUESTS: usize,
    const MAX_PENDING_REPLIES: usize,
> OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS, MAX_PENDING_REPLIES>
{
    /// Tag a tracked data frame this node is sending to `destination`, which may
    /// be any number of hops away.
    ///
    /// The caller must never pass the same `(epoch, seqno)` twice for one
    /// `destination`: the key outlives a reboot, so a repeat would let a
    /// recorded frame verify again. `None` when no live key is held for
    /// `destination`.
    pub fn tag_data(
        &self,
        destination: Mac,
        epoch: u32,
        seqno: u32,
        payload: &[u8],
    ) -> Option<[u8; DATA_TAG_LEN]> {
        let key = self.live_neighbor(destination)?.pairwise_key;
        Some(data_tag(
            &key,
            Mac(self.cert.node_mac),
            destination,
            epoch,
            seqno,
            payload,
        ))
    }

    /// Check the tag of a tracked data frame that names `source` and is
    /// addressed to this node.
    ///
    /// Says nothing about replay: a recorded frame verifies again, and the
    /// receiver's ledger refuses it by its epoch and seqno.
    pub fn verify_data(
        &self,
        source: Mac,
        epoch: u32,
        seqno: u32,
        payload: &[u8],
        tag: &[u8; DATA_TAG_LEN],
    ) -> EndToEndVerdict {
        let Some(neighbor) = self.live_neighbor(source) else {
            return EndToEndVerdict::NoKey;
        };
        EndToEndVerdict::from_match(verify_frame_tag_prefix(
            &neighbor.pairwise_key,
            counter(epoch, seqno),
            &context(DATA_DOMAIN, source, Mac(self.cert.node_mac)),
            payload,
            tag,
        ))
    }

    /// Tag a delivery report this node is sending back to `source`, saying that
    /// of the 64 frames ending at `(epoch, highest)`, those in `bitmap` arrived.
    /// `None` when no live key is held for `source`.
    pub fn tag_report(
        &self,
        source: Mac,
        epoch: u32,
        highest: u32,
        bitmap: u64,
    ) -> Option<[u8; TAG_LEN]> {
        let key = self.live_neighbor(source)?.pairwise_key;
        Some(report_tag(
            &key,
            Mac(self.cert.node_mac),
            source,
            epoch,
            highest,
            bitmap,
        ))
    }

    /// Check the tag of a delivery report that names `reporter` and is addressed
    /// to this node.
    ///
    /// Says nothing about replay: the source's ledger refuses a report from an
    /// earlier boot, and judges each frame only once.
    pub fn verify_report(
        &self,
        reporter: Mac,
        epoch: u32,
        highest: u32,
        bitmap: u64,
        tag: &[u8; TAG_LEN],
    ) -> EndToEndVerdict {
        let Some(neighbor) = self.live_neighbor(reporter) else {
            return EndToEndVerdict::NoKey;
        };
        EndToEndVerdict::from_match(verify_frame_tag(
            &neighbor.pairwise_key,
            counter(epoch, highest),
            &context(REPORT_DOMAIN, reporter, Mac(self.cert.node_mac)),
            &bitmap.to_be_bytes(),
            tag,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::mac;
    use super::super::testutil::member;
    use super::super::testutil::mutual_verify;
    use super::*;
    use wayfinder_auth::Authority;

    const EPOCH: u32 = 7;
    const SEQNO: u32 = 42;
    const BITMAP: u64 = 0x8000_0000_0000_0001;
    const PAYLOAD: &[u8] = b"wayfinder";

    /// Two members of one mesh that hold each other's keys, and their addresses.
    fn pair() -> (OgmAuth, Mac, OgmAuth, Mac) {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let (s_mac, d_mac) = (mac(1), mac(2));
        let mut s = member(&authority, 1, s_mac, 1_000_000);
        let mut d = member(&authority, 2, d_mac, 1_000_000);
        mutual_verify(&mut s, s_mac, &mut d, d_mac);
        (s, s_mac, d, d_mac)
    }

    /// Design 46 §4.5 test 5c. The vectors were cross-checked against an
    /// independent BLAKE2s, so they pin the wire rather than this code.
    #[test]
    fn tags_match_the_design_vectors() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let source = Mac([2, 0, 0, 0, 0, 1]);
        let destination = Mac([2, 0, 0, 0, 0, 2]);

        assert_eq!(
            data_tag(&key, source, destination, EPOCH, SEQNO, PAYLOAD),
            [0x6c, 0x0a, 0x70, 0xf6, 0xc7, 0x8f, 0xd6, 0xd7],
        );
        assert_eq!(
            report_tag(&key, destination, source, EPOCH, SEQNO, BITMAP),
            [
                0xa2, 0xa7, 0x41, 0xb8, 0x2c, 0x95, 0x68, 0xe3, 0xe0, 0xe5, 0x2a, 0x25, 0x28, 0x8e,
                0x07, 0x0e
            ],
        );
    }

    /// The destination accepts the source's own tag, and the source the
    /// destination's report.
    #[test]
    fn each_end_verifies_the_other() {
        let (s, s_mac, d, d_mac) = pair();

        let tag = s.tag_data(d_mac, EPOCH, SEQNO, PAYLOAD).unwrap();
        assert_eq!(
            d.verify_data(s_mac, EPOCH, SEQNO, PAYLOAD, &tag),
            EndToEndVerdict::Verified
        );

        let tag = d.tag_report(s_mac, EPOCH, SEQNO, BITMAP).unwrap();
        assert_eq!(
            s.verify_report(d_mac, EPOCH, SEQNO, BITMAP, &tag),
            EndToEndVerdict::Verified
        );
    }

    /// Test 5b: what a relay can do to a tracked frame it carries. Stripping or
    /// replacing the payload, or renaming the frame, all fail.
    #[test]
    fn a_frame_a_relay_changed_does_not_verify() {
        let (s, s_mac, d, d_mac) = pair();
        let tag = s.tag_data(d_mac, EPOCH, SEQNO, PAYLOAD).unwrap();

        for (what, epoch, seqno, payload) in [
            ("header only", EPOCH, SEQNO, &b""[..]),
            ("junk payload", EPOCH, SEQNO, &b"xxxxxxxxx"[..]),
            ("rewritten epoch", EPOCH + 1, SEQNO, PAYLOAD),
            ("rewritten seqno", EPOCH, SEQNO + 1, PAYLOAD),
            ("epoch and seqno swapped", SEQNO, EPOCH, PAYLOAD),
        ] {
            assert_eq!(
                d.verify_data(s_mac, epoch, seqno, payload, &tag),
                EndToEndVerdict::BadTag,
                "{what}"
            );
        }
    }

    /// The truncated comparison covers all 8 carried bytes.
    #[test]
    fn every_byte_of_the_data_tag_counts() {
        let (s, s_mac, d, d_mac) = pair();
        let tag = s.tag_data(d_mac, EPOCH, SEQNO, PAYLOAD).unwrap();
        for i in 0..DATA_TAG_LEN {
            let mut flipped = tag;
            flipped[i] ^= 1;
            assert_eq!(
                d.verify_data(s_mac, EPOCH, SEQNO, PAYLOAD, &flipped),
                EndToEndVerdict::BadTag,
                "byte {i}"
            );
        }
    }

    /// Test 5: a report with any field changed is refused.
    #[test]
    fn a_report_a_relay_changed_does_not_verify() {
        let (s, s_mac, d, d_mac) = pair();
        let tag = d.tag_report(s_mac, EPOCH, SEQNO, BITMAP).unwrap();
        for (what, epoch, highest, bitmap) in [
            ("epoch", EPOCH + 1, SEQNO, BITMAP),
            ("highest", EPOCH, SEQNO + 1, BITMAP),
            ("bitmap", EPOCH, SEQNO, u64::MAX),
        ] {
            assert_eq!(
                s.verify_report(d_mac, epoch, highest, bitmap, &tag),
                EndToEndVerdict::BadTag,
                "{what}"
            );
        }
    }

    /// The pairwise key is the same in both directions, so a tag sent back to
    /// the node that made it must not verify as the peer's.
    #[test]
    fn a_tag_does_not_verify_in_the_reverse_direction() {
        let (s, _, _, d_mac) = pair();
        let data = s.tag_data(d_mac, EPOCH, SEQNO, PAYLOAD).unwrap();
        assert_eq!(
            s.verify_data(d_mac, EPOCH, SEQNO, PAYLOAD, &data),
            EndToEndVerdict::BadTag
        );
        let report = s.tag_report(d_mac, EPOCH, SEQNO, BITMAP).unwrap();
        assert_eq!(
            s.verify_report(d_mac, EPOCH, SEQNO, BITMAP, &report),
            EndToEndVerdict::BadTag
        );
    }

    /// Test 5: a report made for one source does not verify at another, whose
    /// key with the destination differs.
    #[test]
    fn a_report_for_another_source_does_not_verify() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let (s_mac, d_mac, other_mac) = (mac(1), mac(2), mac(3));
        let mut s = member(&authority, 1, s_mac, 1_000_000);
        let mut d = member(&authority, 2, d_mac, 1_000_000);
        let mut other = member(&authority, 3, other_mac, 1_000_000);
        mutual_verify(&mut s, s_mac, &mut d, d_mac);
        mutual_verify(&mut other, other_mac, &mut d, d_mac);

        let tag = d.tag_report(other_mac, EPOCH, SEQNO, BITMAP).unwrap();
        assert_eq!(
            s.verify_report(d_mac, EPOCH, SEQNO, BITMAP, &tag),
            EndToEndVerdict::BadTag
        );
    }

    /// The domain strings keep the roles apart: eight payload bytes equal to a
    /// report's bitmap do not make a data tag out of a report tag.
    #[test]
    fn a_report_tag_is_not_a_data_tag() {
        let (_, s_mac, d, _) = pair();
        let report = d.tag_report(s_mac, EPOCH, SEQNO, BITMAP).unwrap();
        let data = d
            .tag_data(s_mac, EPOCH, SEQNO, &BITMAP.to_be_bytes())
            .unwrap();
        assert_ne!(report[..DATA_TAG_LEN], data);
    }

    /// With no key for the other end there is nothing to make or check a tag
    /// with. That is told apart from a bad tag, because it is a full key cache
    /// or an unheard peer rather than a forgery.
    #[test]
    fn an_unknown_peer_has_no_key() {
        let (s, ..) = pair();
        let stranger = mac(8);
        assert_eq!(s.tag_data(stranger, EPOCH, SEQNO, PAYLOAD), None);
        assert_eq!(s.tag_report(stranger, EPOCH, SEQNO, BITMAP), None);
        assert_eq!(
            s.verify_data(stranger, EPOCH, SEQNO, PAYLOAD, &[0; DATA_TAG_LEN]),
            EndToEndVerdict::NoKey
        );
        assert_eq!(
            s.verify_report(stranger, EPOCH, SEQNO, BITMAP, &[0; TAG_LEN]),
            EndToEndVerdict::NoKey
        );
    }

    /// A revoked peer's key is gone, so it can no longer earn a "received".
    #[test]
    fn an_evicted_peer_has_no_key() {
        let (s, s_mac, mut d, d_mac) = pair();
        let tag = s.tag_data(d_mac, EPOCH, SEQNO, PAYLOAD).unwrap();
        d.evict_neighbor(s_mac);
        assert_eq!(
            d.verify_data(s_mac, EPOCH, SEQNO, PAYLOAD, &tag),
            EndToEndVerdict::NoKey
        );
    }
}
