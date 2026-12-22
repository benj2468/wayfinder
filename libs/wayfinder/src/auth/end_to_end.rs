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
