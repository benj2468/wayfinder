//! Keeps the WireGuard tunnel in step with the mesh (design 70).
//!
//! `wayfinder-wireguard` decides the peers and talks to the kernel. This is the
//! part that knows the router: what to copy out of it, and how often.

use std::convert::Infallible;
use std::time::Duration;

use tokio::time::Instant;
use tokio::time::MissedTickBehavior;
use wayfinder::interfaces::frame::Mac;
use wayfinder::wayfinder_auth::Clocked;
use wayfinder::wayfinder_auth::Keypair;
use wayfinder::wayfinder_auth::MembershipCert;
use wayfinder::wayfinder_auth::TrustAnchor;
use wayfinder_wireguard::Kernel;
use wayfinder_wireguard::Member;
use wayfinder_wireguard::MeshView;
use wayfinder_wireguard::Orchestrator;
use wayfinder_wireguard::OwnIdentity;

/// How often the peers are compared with the members: the longest a revoked
/// node's tunnel outlives the revocation's arrival here.
const SYNC_EVERY: Duration = Duration::from_secs(1);

/// How many syncs pass between looks at the kernel's handshakes. They are
/// judged against [`wayfinder_wireguard::SESSION_LIFETIME`], so seconds do not
/// matter.
const SYNCS_PER_SESSION_CHECK: u32 = 10;

/// What the tunnel needs from the router's auth state, copied out so that the
/// router's lock is held only for the copy.
pub struct MeshFacts {
    /// The certificate this node routes under.
    pub own_cert: MembershipCert,
    /// The mesh it is in.
    pub anchor: TrustAnchor,
    /// Members whose own signed advert has verified.
    pub members: Vec<Member>,
    /// Members a revocation shuts out.
    pub revoked: Vec<Mac>,
    /// The clock certificates are judged against.
    pub clock: Clocked,
}

/// Follow the mesh for as long as the node runs.
///
/// `read` returns this node's identity seed, and its [`MeshFacts`] once it is
/// in a mesh. A change the kernel refuses is reported and tried again at the
/// next sync: the mesh still routes without its tunnel, so it is no reason to
/// stop the node.
pub async fn run<K: Kernel, F: Future<Output = (Option<[u8; 32]>, Option<MeshFacts>)>>(
    kernel: K,
    mut read: impl FnMut() -> F,
) -> Infallible {
    let mut tunnel = Orchestrator::new(kernel);
    let mut last_error = String::new();
    let start = Instant::now();
    let mut ticks = tokio::time::interval(SYNC_EVERY);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut syncs = 0u32;
    loop {
        ticks.tick().await;
        let (seed, facts) = read().await;
        let mut outcome = tunnel.sync(&view(seed, facts)).await;
        syncs = syncs.wrapping_add(1);
        if outcome.is_ok() && syncs.is_multiple_of(SYNCS_PER_SESSION_CHECK) {
            outcome = tunnel.forget_ended_sessions(start.elapsed()).await;
        }
        // Said once per distinct failure, since the retry repeats it every
        // second.
        let error = outcome.err().map(|e| e.to_string()).unwrap_or_default();
        if error != last_error {
            if error.is_empty() {
                tracing::info!("wireguard: the tunnel is up to date again");
            } else {
                tracing::warn!(%error, "wireguard: could not update the tunnel; retrying");
            }
            last_error = error;
        }
    }
}

/// The view the peers are decided from.
fn view(seed: Option<[u8; 32]>, facts: Option<MeshFacts>) -> MeshView {
    let Some(facts) = facts else {
        return MeshView {
            own: None,
            members: Vec::new(),
            revoked: Vec::new(),
            clock: Clocked::Unknown,
        };
    };
    // Other nodes encrypt to the key in this node's certificate, so a seed that
    // does not derive it is of no use here.
    let own = seed
        .map(|s| Keypair::from_seed(&s))
        .filter(|k| k.x_pubkey() == facts.own_cert.x_pubkey)
        .map(|k| OwnIdentity {
            private_key: k.x_secret_bytes(),
            ed_pubkey: k.ed_pubkey(),
            mesh: facts.anchor,
        });
    MeshView {
        own,
        members: facts.members,
        revoked: facts.revoked,
        clock: facts.clock,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder::wayfinder_auth::Authority;

    fn facts(seed: u8) -> MeshFacts {
        let authority = Authority::from_seed(&[1; 32], 7);
        let k = Keypair::from_seed(&[seed; 32]);
        MeshFacts {
            own_cert: authority.issue_cert(k.derived_mac(), k.ed_pubkey(), k.x_pubkey(), 0, 1000),
            anchor: authority.trust_anchor(),
            members: Vec::new(),
            revoked: Vec::new(),
            clock: Clocked::At(100),
        }
    }

    /// WireGuard gets the private half of the key other nodes read from this
    /// node's certificate.
    #[test]
    fn the_tunnel_key_is_the_certificates_key() {
        let own = view(Some([2; 32]), Some(facts(2))).own.unwrap();
        let k = Keypair::from_seed(&[2; 32]);
        assert_eq!(own.private_key, k.x_secret_bytes());
        assert_eq!(own.ed_pubkey, k.ed_pubkey());
    }

    /// In no mesh, without a seed, or with one the certificate is not for,
    /// there is no tunnel rather than one nobody can reach.
    #[test]
    fn no_identity_without_a_matching_certificate() {
        assert!(view(Some([2; 32]), None).own.is_none());
        assert!(view(None, Some(facts(2))).own.is_none());
        assert!(view(Some([3; 32]), Some(facts(2))).own.is_none());
    }
}
