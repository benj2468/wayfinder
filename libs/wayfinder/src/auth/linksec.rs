//! What the hop-by-hop key exchange reads from this node's certificates.

use interfaces::frame::Mac;
use wayfinder_auth::MembershipCert;
use wayfinder_linksec::Membership;
use wayfinder_linksec::Neighbor;

use super::NeighborKeys;
use super::OgmAuth;

impl<const NEIGHBOR_KEYS: usize, const REVOKED: usize, const IN_FLIGHT: usize, const REPLIES: usize>
    Membership for OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT, REPLIES>
{
    fn own_cert(&self) -> &MembershipCert {
        OgmAuth::own_cert(self)
    }

    /// One hop only: the cache also holds originators heard through a relay,
    /// so this asks for an OGM heard from the neighbour itself, lately.
    fn neighbor(&self, mac: Mac) -> Option<Neighbor> {
        let n = self.live_neighbor(mac)?;
        (n.direct_until > self.now_secs() && !self.is_shunned(mac)).then(|| Neighbor {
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
        });
    }
}
