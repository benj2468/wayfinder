//! The hash of the revocations this node holds, which each of its OGMs carries
//! in two header bytes, so a neighbour can see that the two sets differ
//! (design 68 §3.2).

use wayfinder_auth::revocation_set_hash;

use super::*;

/// The bit of the hash that says the sender's list is full, so it can only take
/// in a record by dropping another.
const LIST_FULL: u16 = 1 << 15;

impl<
    const MAX_NEIGHBOR_KEYS: usize,
    const MAX_REVOKED: usize,
    const MAX_IN_FLIGHT_CERT_REQUESTS: usize,
    const MAX_PENDING_REPLIES: usize,
> OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS, MAX_PENDING_REPLIES>
{
    /// What this node's OGM numbered `seqno` says about the revocations it
    /// holds: [`revocation_set_hash`] in the low 15 bits and [`LIST_FULL`], or 0
    /// if none is live.
    pub(super) fn revocation_hash(&self, seqno: u32) -> u16 {
        let Some(digests) = self.revocations.live_digests(self.wall) else {
            return 0;
        };
        let full = if self.revocations.is_full() {
            LIST_FULL
        } else {
            0
        };
        revocation_set_hash(seqno, digests) | full
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::*;
    use wayfinder_auth::Authority;

    /// The header byte with the `full` bit and the hash's high bits.
    const HI: usize = 3;
    /// The header byte with the hash's low bits.
    const LO: usize = 14;

    fn authority() -> Authority {
        Authority::from_seed(&[1; 32], 0xABCD)
    }

    /// `auth`'s signed OGM number `seqno`.
    fn signed_ogm(auth: &mut OgmAuth, seqno: u32) -> ([u8; 512], usize) {
        let (mut buf, len) = bare_ogm(Mac(auth.cert.node_mac), seqno);
        let len = auth.augment_ogm(0, &mut buf, len).expect("augment");
        (buf, len)
    }

    /// The two hash bytes of `auth`'s OGM number `seqno`.
    fn hash(auth: &mut OgmAuth, seqno: u32) -> u16 {
        let (buf, _) = signed_ogm(auth, seqno);
        u16::from_be_bytes([buf[HI], buf[LO]])
    }

    fn revoke(auth: &mut OgmAuth, n: u8, not_after: u64) {
        assert!(auth.ingest_revocation(&authority().revoke(mac(n), 50, not_after)));
    }

    #[test]
    fn a_node_that_holds_no_revocation_sends_zero() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        assert_eq!(hash(&mut a, 7), 0);
    }

    /// The order the records arrived in must not matter: two neighbours rarely
    /// learn them in the same one.
    #[test]
    fn nodes_with_the_same_revocations_send_the_same_hash() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        let mut b = member(&authority(), 3, mac(3), 1000);
        for n in [7, 8, 9] {
            revoke(&mut a, n, 1000);
        }
        for n in [9, 7, 8] {
            revoke(&mut b, n, 1000);
        }
        let held = hash(&mut a, 7);
        assert_ne!(held, 0);
        assert_eq!(held, hash(&mut b, 7));
    }

    /// Each step is a different set, a newer record for a MAC already held
    /// included.
    #[test]
    fn a_change_to_the_set_changes_the_hash() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        revoke(&mut a, 7, 1000);
        let one = hash(&mut a, 7);
        revoke(&mut a, 8, 1000);
        let two = hash(&mut a, 7);
        assert!(a.ingest_revocation(&authority().revoke(mac(8), 60, 1000)));
        let newer = hash(&mut a, 7);
        assert_ne!(one, two);
        assert_ne!(two, newer);
        assert_ne!(one, newer);
    }

    /// 15 bits is short enough for two sets to share a hash by chance, so the
    /// next OGM must not repeat it.
    #[test]
    fn the_hash_differs_from_one_ogm_to_the_next() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        revoke(&mut a, 7, 1000);
        assert_ne!(hash(&mut a, 7), hash(&mut a, 8));
    }

    #[test]
    fn a_full_list_sets_the_top_bit() {
        let kp = Keypair::from_seed(&[2; 32]);
        let cert = authority().issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut a: OgmAuth<4, 2, 2, 2> =
            OgmAuth::with_capacities(kp, cert, authority().trust_anchor());
        a.set_time(Duration::from_secs(100), Clocked::At(100));
        let mut full = |n| {
            assert!(a.ingest_revocation(&authority().revoke(mac(n), 50, 1000)));
            let (mut buf, len) = bare_ogm(mac(2), 7);
            a.augment_ogm(0, &mut buf, len).expect("augment");
            assert_ne!(u16::from_be_bytes([buf[HI], buf[LO]]) & 0x7fff, 0);
            buf[HI] & 0x80 != 0
        };
        assert!(!full(7), "one of two places taken");
        assert!(full(8), "both places taken");
    }

    /// Neighbours prune an expired record at slightly different times, and must
    /// not offer it to each other then.
    #[test]
    fn a_record_about_to_expire_is_not_counted() {
        let mut a = member(&authority(), 2, mac(2), 5000);
        revoke(&mut a, 7, 400);
        assert_eq!(hash(&mut a, 7), 0, "300 s left at t = 100");
        a.set_time(Duration::from_secs(101), Clocked::Unknown);
        assert_ne!(hash(&mut a, 7), 0, "no clock, so no proof it expires");
    }

    /// Signed at no cost in bytes: a relay copies both bytes unchanged.
    #[test]
    fn a_changed_hash_is_rejected() {
        for byte in [HI, LO] {
            let mut a = member(&authority(), 2, mac(2), 1000);
            let mut b = member(&authority(), 3, mac(3), 1000);
            let (mut buf, len) = signed_ogm(&mut a, 7);
            buf[byte] ^= 1;
            assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
        }
    }

    /// `verify_ogm` skips the signature check for a copy of the OGM it last
    /// checked. A copy with another hash is not one.
    #[test]
    fn a_changed_hash_on_a_repeated_copy_is_rejected() {
        for byte in [HI, LO] {
            let mut a = member(&authority(), 2, mac(2), 1000);
            let mut b = member(&authority(), 3, mac(3), 1000);
            let (mut buf, len) = signed_ogm(&mut a, 7);
            assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);
            buf[byte] ^= 1;
            assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
        }
    }

    /// The hash covers the records the OGM itself carries, so a receiver compares
    /// after taking them in.
    #[test]
    fn an_ogm_with_a_hash_verifies_and_its_records_give_the_same_hash() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        let mut b = member(&authority(), 3, mac(3), 1000);
        revoke(&mut a, 7, 1000);
        let (buf, len) = signed_ogm(&mut a, 7);
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);
        assert_ne!(buf[LO] | buf[HI], 0);
        assert_eq!(hash(&mut b, 7), u16::from_be_bytes([buf[HI], buf[LO]]));
    }
}
