//! Cutting revocation records out of a relayed OGM that is too long for one of
//! this node's links (design 45 §3.3).

use super::*;

/// Drop [`TvlvType::Revoke`] records from the OGM in `buf[..len]`, the last one
/// first, until it is at most `limit` bytes long or has none left. Returns its
/// new length, which is still over `limit` when the rest does not fit.
///
/// Only those records can go: the originator's signature covers its address,
/// sequence number and certificate, so the trimmed OGM still verifies, and the
/// mesh root signed each record on its own. The relay read them before this, and
/// its own OGMs carry each one it stored across every link where those have room
/// for it. That leaves two gaps. With full certificates an OGM has no such room
/// on a BLE link, so there a cut record does not cross at all. And a relay does
/// not store a record that revokes the relay itself.
///
/// `buf` comes off the air. An OGM whose records do not add up to its
/// `tvlv_len` and to `len` is left as it is.
pub fn trim_revocations(buf: &mut [u8], len: usize, limit: usize) -> usize {
    let Some(ogm) = buf.get_mut(..len) else {
        return len;
    };
    let mut kept = len;
    while kept > limit {
        let Some((start, end)) = last_revocation(&ogm[..kept]) else {
            break;
        };
        ogm.copy_within(end..kept, start);
        kept -= end - start;
        // Fits: it is less than the `tvlv_len` that `last_revocation` checked.
        let tvlv_len = (kept - OGM_HDR) as u16;
        ogm[TVLV_LEN_OFF..OGM_HDR].copy_from_slice(&tvlv_len.to_be_bytes());
    }
    kept
}

/// Where the last [`TvlvType::Revoke`] record in `ogm` starts and ends, header
/// included. `None` if there is none, or the records do not add up.
fn last_revocation(ogm: &[u8]) -> Option<(usize, usize)> {
    let (hdr, tail) = BatmanOgmPacket::ref_from_prefix(ogm).ok()?;
    if usize::from(u16::from_be(hdr.tvlv_len)) != tail.len() {
        return None;
    }
    let mut last = None;
    let mut off = 0;
    while off < tail.len() {
        let (record, _) = BatmanTvlvHdr::ref_from_prefix(&tail[off..]).ok()?;
        let end = off + TVLV_HDR + usize::from(u16::from_be(record.len));
        if end > tail.len() {
            return None;
        }
        if record.tvlv_type == TvlvType::Revoke.as_u8() {
            last = Some((OGM_HDR + off, OGM_HDR + end));
        }
        off = end;
    }
    last
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::testutil::bare_ogm;
    use super::testutil::mac;
    use super::testutil::member;
    use super::*;
    use wayfinder_auth::Authority;

    const REVOKE_RECORD: usize = TVLV_HDR + REVOKE_LEN;

    /// A full-certificate OGM from `mac(1)` carrying `revoked` records, as a
    /// relay forwards it: its own `PrevSender` record comes last.
    fn relayed_ogm(authority: &Authority, revoked: u8) -> std::vec::Vec<u8> {
        let mut origin = member(authority, 1, mac(1), 1000);
        for n in 0..revoked {
            assert!(origin.ingest_revocation(&authority.revoke(mac(20 + n), 50, 1000)));
        }
        let (bare, len) = bare_ogm(mac(1), 1);
        let mut buf = std::vec![0; 1024];
        buf[..len].copy_from_slice(&bare[..len]);
        let len = origin.augment_ogm(0, &mut buf, len).unwrap();
        let end = <OgmAuth>::write_tvlv(&mut buf, len, TvlvType::PrevSender, mac(3).as_bytes());
        buf.truncate(end);
        let tvlv_len = u16::try_from(end - OGM_HDR).unwrap();
        buf[TVLV_LEN_OFF..OGM_HDR].copy_from_slice(&tvlv_len.to_be_bytes());
        buf
    }

    fn revoked_in(ogm: &[u8]) -> std::vec::Vec<&[u8]> {
        iter_tvlv(&ogm[OGM_HDR..], TvlvType::Revoke).collect()
    }

    #[test]
    fn trimming_keeps_everything_but_the_last_records() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let whole = relayed_ogm(&authority, 4);

        for kept in 0..=4 {
            let mut ogm = whole.clone();
            // One byte short of the next record, so the limit is not exact.
            let limit = whole.len() - (4 - kept) * REVOKE_RECORD + REVOKE_RECORD - 1;
            let len = trim_revocations(&mut ogm, whole.len(), limit);
            ogm.truncate(len);

            assert_eq!(len, whole.len() - (4 - kept) * REVOKE_RECORD);
            let tvlv_len = u16::from_be_bytes([ogm[TVLV_LEN_OFF], ogm[TVLV_LEN_OFF + 1]]);
            assert_eq!(usize::from(tvlv_len), len - OGM_HDR);
            assert_eq!(revoked_in(&ogm), revoked_in(&whole)[..kept]);
            for kind in [TvlvType::Cert, TvlvType::OgmSig, TvlvType::PrevSender] {
                assert_eq!(
                    find_tvlv(&ogm[OGM_HDR..], kind),
                    find_tvlv(&whole[OGM_HDR..], kind)
                );
            }
            let mut listener = member(&authority, 2, mac(2), 1000);
            assert!(matches!(listener.verify_ogm(&ogm), OgmVerdict::Verified));
        }
    }

    #[test]
    fn an_ogm_that_fits_is_left_alone() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let whole = relayed_ogm(&authority, 2);
        let mut ogm = whole.clone();
        assert_eq!(
            trim_revocations(&mut ogm, whole.len(), whole.len()),
            whole.len()
        );
        assert_eq!(ogm, whole);
    }

    /// Whatever arrives, the answer is the input untouched or a shorter OGM
    /// whose records still add up.
    #[test]
    fn a_damaged_ogm_is_trimmed_whole_or_not_at_all() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let whole = relayed_ogm(&authority, 4);
        let mut state = 0x9E37_79B9_u32;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as usize % below
        };
        let mut trimmed = 0;
        for _ in 0..20_000 {
            let mut ogm = whole.clone();
            for _ in 0..random(4) {
                let at = random(ogm.len());
                ogm[at] = random(256) as u8;
            }
            let len = match random(4) {
                0 => random(ogm.len() + 1),
                _ => ogm.len(),
            };
            let before = ogm.clone();
            let after = trim_revocations(&mut ogm, len, random(700));
            if after == len {
                assert_eq!(ogm, before);
                continue;
            }
            trimmed += 1;
            assert!(after < len);
            let mut off = OGM_HDR;
            while off < after {
                off += TVLV_HDR + usize::from(u16::from_be_bytes([ogm[off + 2], ogm[off + 3]]));
            }
            assert_eq!(off, after);
        }
        assert!(trimmed > 0);
        for len in 0..=OGM_HDR {
            assert_eq!(trim_revocations(&mut whole.clone()[..len], len, 0), len);
        }
        assert_eq!(trim_revocations(&mut [], 40, 0), 40);
    }
}
