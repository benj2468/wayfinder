//! What the hop-by-hop key exchange reads from this node's certificates.

use batman::wire::BatmanOgmPacket;
use interfaces::frame::Mac;
use wayfinder_auth::MembershipCert;
use wayfinder_linksec::Membership;
use wayfinder_linksec::Neighbor;
use zerocopy::FromBytes;

use super::NeighborKeys;
use super::OgmAuth;

impl<const NEIGHBOR_KEYS: usize, const REVOKED: usize, const IN_FLIGHT: usize, const REPLIES: usize>
    OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT, REPLIES>
{
    /// Record that `ogm`, which has just verified, came on `iface_idx` from its
    /// own originator `src`, so `src` is a one-hop neighbour there
    /// ([`Membership::neighbor`]). A relayed OGM, or an interface past the
    /// eighth, records nothing.
    pub(crate) fn note_direct_iface(&mut self, src: Mac, iface_idx: usize, ogm: &[u8]) {
        let Ok((header, _)) = BatmanOgmPacket::ref_from_prefix(ogm) else {
            return;
        };
        if header.orig != src || iface_idx >= 8 {
            return;
        }
        if let Some(n) = self.neighbors.iter_mut().find(|n| n.cert.mac == src) {
            n.direct_ifaces |= 1 << iface_idx;
        }
    }
}

impl<const NEIGHBOR_KEYS: usize, const REVOKED: usize, const IN_FLIGHT: usize, const REPLIES: usize>
    Membership for OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT, REPLIES>
{
    fn own_cert(&self) -> &MembershipCert {
        OgmAuth::own_cert(self)
    }

    /// One hop only, and on `iface`: the cache also holds originators heard
    /// through a relay, so this asks for an OGM heard from the neighbour
    /// itself, lately, on this interface.
    fn neighbor(&self, iface: u8, mac: Mac) -> Option<Neighbor> {
        let n = self.live_neighbor(mac)?;
        let on_iface = iface < 8 && n.direct_ifaces & (1 << iface) != 0;
        (on_iface && n.direct_until > self.now_secs() && !self.is_shunned(mac)).then(|| Neighbor {
            fingerprint: n.raw_cert.fingerprint(),
            key: n.pairwise_key,
        })
    }

    fn verify(&self, cert: &MembershipCert) -> bool {
        self.anchor.verify_cert(cert, self.wall).is_ok_and(|v| {
            !self
                .revocations
                .records()
                .any(|r| r.cancels_under(&v, self.wall))
        })
    }

    fn agree(&self, x_pubkey: &[u8; 32]) -> Option<[u8; 32]> {
        self.keypair.pairwise_key(x_pubkey).ok()
    }

    fn admit(&mut self, cert: &MembershipCert, key: [u8; 32]) {
        let Ok(verified) = self.anchor.verify_cert(cert, self.wall) else {
            return;
        };
        let _ = self.cache_neighbor(NeighborKeys {
            cert: verified,
            pairwise_key: key,
            raw_cert: *cert,
            last_ogm: None,
            held_until: 0,
            cert_heard: 0,
            direct_until: 0,
            direct_ifaces: 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use wayfinder_auth::Authority;
    use wayfinder_linksec::Membership;

    use super::super::OgmVerdict;
    use super::super::testutil::*;
    use super::*;

    /// `node` verifies member `n`'s OGM, put on the air by `sender`, on
    /// `iface_idx`, as `CentralRouter` does.
    fn hears(authority: &Authority, node: &mut OgmAuth, n: u8, sender: Mac, iface_idx: usize) {
        let mut peer = member(authority, n, mac(n), 1_000_000);
        let (mut buf, len) = bare_ogm(mac(n), 1);
        let len = peer.augment_ogm(0, &mut buf, len).expect("augment");
        assert_eq!(
            node.verify_ogm_from(sender, &buf[..len]),
            OgmVerdict::Verified
        );
        node.note_direct_iface(sender, iface_idx, &buf[..len]);
    }

    /// Design 70 §3.3: a neighbour is one only on the interface its own OGMs
    /// arrive on, so frames forged in its name on another interface get no
    /// key exchange there.
    #[test]
    fn a_neighbour_is_one_only_on_the_interface_it_is_heard_on() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = member(&authority, 1, mac(1), 1_000_000);
        hears(&authority, &mut node, 2, mac(2), 0);
        assert!(node.neighbor(0, mac(2)).is_some());
        assert!(node.neighbor(1, mac(2)).is_none());
        hears(&authority, &mut node, 2, mac(2), 1);
        assert!(node.neighbor(1, mac(2)).is_some());
        assert!(node.neighbor(0, mac(2)).is_some(), "still heard on 0");
    }

    /// An originator heard only through a relay is no neighbour on the
    /// interface the relay sent it on.
    #[test]
    fn a_relayed_originator_is_no_neighbour() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = member(&authority, 1, mac(1), 1_000_000);
        hears(&authority, &mut node, 3, mac(2), 0);
        assert!(node.neighbor(0, mac(3)).is_none());
    }

    /// An interface index past the mask's eighth bit records nothing and
    /// panics nowhere.
    #[test]
    fn an_interface_past_the_eighth_records_nothing() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = member(&authority, 1, mac(1), 1_000_000);
        hears(&authority, &mut node, 2, mac(2), 8);
        assert!((0..8).all(|i| node.neighbor(i, mac(2)).is_none()));
        assert!(node.neighbor(200, mac(2)).is_none());
    }
}
