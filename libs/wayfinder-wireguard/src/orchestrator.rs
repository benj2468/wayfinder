//! Which peers the tunnel should have, and the changes that get it there.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt::Display;
use std::future::Future;
use std::net::Ipv6Addr;
use std::time::Duration;

use interfaces::frame::Mac;
use wayfinder_auth::Clocked;
use wayfinder_auth::TrustAnchor;

use crate::addr;

/// The most peers held at once: the host profile's certificate capacity, past
/// which the router could not name more members anyway.
pub const MAX_PEERS: usize = 1024;

/// How long a WireGuard session lasts without a new handshake
/// (`REJECT_AFTER_TIME` in its paper). Past it, re-creating a peer costs
/// nothing it still had.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(180);

/// When the kernel last completed a handshake with a peer, as it reports it:
/// wall-clock seconds and nanoseconds. Only ever compared for equality, since
/// the wall clock may jump.
pub type HandshakeStamp = (i64, i64);

/// This node's side of the tunnel.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnIdentity {
    /// The X25519 secret whose public half this node's certificate carries.
    pub private_key: [u8; 32],
    /// The Ed25519 identity key the tunnel address is computed from.
    pub ed_pubkey: [u8; 32],
    /// The mesh this node is in. A node that moves to another keeps its keys
    /// but not its peers.
    pub mesh: TrustAnchor,
}

/// Prints everything but the private key.
impl std::fmt::Debug for OwnIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnIdentity")
            .field("address", &addr::tunnel_address(&self.ed_pubkey))
            .finish_non_exhaustive()
    }
}

/// A member whose own signed advert the router has verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    /// The address its certificate binds its keys to.
    pub mac: Mac,
    /// Its Ed25519 identity key.
    pub ed_pubkey: [u8; 32],
    /// Its X25519 key, which is its WireGuard public key.
    pub x_pubkey: [u8; 32],
    /// When its certificate expires, in unix seconds.
    pub not_after: u64,
}

/// What the router knows, as of one moment.
#[derive(Clone, Debug)]
pub struct MeshView {
    /// This node's identity, or `None` while it belongs to no mesh.
    pub own: Option<OwnIdentity>,
    /// The members the router holds a certificate for *and* has verified an
    /// advert from.
    ///
    /// The advert matters. A node signs its own certificate into it, so it
    /// vouches for the X25519 key there. A certificate alone is only the mesh
    /// root's word, and a stolen root key could name a key of the thief's.
    pub members: Vec<Member>,
    /// Members a revocation this node holds currently shuts out.
    pub revoked: Vec<Mac>,
    /// The clock certificates are judged against.
    pub clock: Clocked,
}

/// One WireGuard peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The member's mesh address, which its outer address is computed from.
    pub mac: Mac,
    /// Its WireGuard public key.
    pub public_key: [u8; 32],
    /// Its address inside the tunnel, the only one it may send from.
    pub address: Ipv6Addr,
}

impl From<&Member> for Peer {
    fn from(m: &Member) -> Self {
        Self {
            mac: m.mac,
            public_key: m.x_pubkey,
            address: addr::tunnel_address(&m.ed_pubkey),
        }
    }
}

/// The kernel's side of the tunnel, behind a trait so that what decides the
/// peers is tested without root.
pub trait Kernel {
    /// Why a change was refused.
    type Error: Display;

    /// Take this node's key and address, dropping every peer. `None` leaves the
    /// tunnel with no key and no address, so nothing can use it.
    fn set_identity(
        &mut self,
        own: Option<&OwnIdentity>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Add `peer`. Sends nothing.
    fn add_peer(&mut self, peer: &Peer) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Remove `peer`, ending its session at once. Not an error if it is absent.
    fn remove_peer(&mut self, peer: &Peer) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Each peer's last handshake, by public key. A peer that never completed
    /// one is left out.
    fn last_handshakes(
        &mut self,
    ) -> impl Future<Output = Result<HashMap<[u8; 32], HandshakeStamp>, Self::Error>> + Send;
}

/// A peer the kernel holds.
struct Held {
    peer: Peer,
    /// When its certificate expires, in unix seconds.
    not_after: u64,
    /// Its newest handshake, and when this node first saw it, on the monotonic
    /// clock.
    handshake: Option<(HandshakeStamp, Duration)>,
}

/// Keeps the kernel's peers in step with the mesh's members.
pub struct Orchestrator<K> {
    kernel: K,
    /// The identity the kernel was last given. The outer `None` is "never set".
    own: Option<Option<OwnIdentity>>,
    held: HashMap<Mac, Held>,
}

impl<K: Kernel> Orchestrator<K> {
    /// Manage the tunnel behind `kernel`, which must hold no peers yet.
    pub fn new(kernel: K) -> Self {
        Self {
            kernel,
            own: None,
            held: HashMap::new(),
        }
    }

    /// The peers the kernel holds, in no particular order.
    pub fn peers(&self) -> impl Iterator<Item = &Peer> {
        self.held.values().map(|h| &h.peer)
    }

    /// Bring the kernel's peers in line with `view`.
    ///
    /// Stops at the first change the kernel refuses. What was applied is
    /// remembered and the rest is still a difference, so the next call retries
    /// it. Removals come first: a peer that should go never waits on one that
    /// should come.
    pub async fn sync(&mut self, view: &MeshView) -> Result<(), K::Error> {
        if self.own.as_ref() != Some(&view.own) {
            // Forgotten before the call: if it fails halfway, the kernel's state
            // is unknown and has to be set again.
            self.own = None;
            self.held.clear();
            self.kernel.set_identity(view.own.as_ref()).await?;
            self.own = Some(view.own.clone());
        }
        let Some(own) = &view.own else {
            return Ok(());
        };

        let revoked: HashSet<Mac> = view.revoked.iter().copied().collect();
        // A node can hear its own advert come back, and the kernel silently drops
        // a peer with its own key.
        let members: HashMap<Mac, &Member> = view
            .members
            .iter()
            .filter(|m| m.ed_pubkey != own.ed_pubkey)
            .filter(|m| !revoked.contains(&m.mac) && !view.clock.proves_past(m.not_after))
            .map(|m| (m.mac, m))
            .collect();

        // A member the router no longer lists stays until its certificate
        // expires: its key may only have been displaced from a full cache.
        let stale: Vec<Mac> = self
            .held
            .iter()
            .filter(|(mac, held)| match members.get(mac) {
                Some(m) => Peer::from(*m) != held.peer,
                None => revoked.contains(mac) || view.clock.proves_past(held.not_after),
            })
            .map(|(mac, _)| *mac)
            .collect();
        for mac in stale {
            if let Some(held) = self.held.get(&mac) {
                let peer = held.peer;
                self.kernel.remove_peer(&peer).await?;
                self.held.remove(&mac);
                tracing::info!(?mac, "wireguard: removed peer");
            }
        }

        let mut keys: HashSet<[u8; 32]> = self.held.values().map(|h| h.peer.public_key).collect();
        // In address order, so that which member is refused below does not
        // depend on a hash map.
        let mut wanted: Vec<&Member> = members.into_values().collect();
        wanted.sort_by_key(|m| m.mac.0);
        for m in wanted {
            if let Some(held) = self.held.get_mut(&m.mac) {
                held.not_after = m.not_after;
                continue;
            }
            if self.held.len() >= MAX_PEERS {
                tracing::debug!(mac = ?m.mac, "wireguard: no room for another peer");
                break;
            }
            // WireGuard names a peer by its key alone, so a second member with
            // the same one would take over the first's entry. Whichever came
            // first keeps it.
            if !keys.insert(m.x_pubkey) {
                tracing::debug!(mac = ?m.mac, "wireguard: member claims a key another holds");
                continue;
            }
            let peer = Peer::from(m);
            self.kernel.add_peer(&peer).await?;
            self.held.insert(
                m.mac,
                Held {
                    peer,
                    not_after: m.not_after,
                    handshake: None,
                },
            );
            tracing::info!(mac = ?m.mac, address = %peer.address, "wireguard: added peer");
        }
        Ok(())
    }

    /// Re-create every peer whose session has run out.
    ///
    /// WireGuard refuses a handshake dated before the last one it accepted, so
    /// a peer that restarts with its clock behind is locked out for as long as
    /// this node remembers that date. Re-creating the peer forgets it. That is
    /// done only once the session is over, so a live one is never cut.
    ///
    /// `now` is a monotonic clock, since the wall clock is what cannot be
    /// trusted here.
    pub async fn forget_ended_sessions(&mut self, now: Duration) -> Result<(), K::Error> {
        let stamps = self.kernel.last_handshakes().await?;
        let mut ended = Vec::new();
        for (mac, held) in &mut self.held {
            let Some(stamp) = stamps.get(&held.peer.public_key).copied() else {
                held.handshake = None;
                continue;
            };
            match held.handshake {
                Some((known, seen)) if known == stamp => {
                    if now.saturating_sub(seen) > SESSION_LIFETIME {
                        ended.push(*mac);
                    }
                }
                _ => held.handshake = Some((stamp, now)),
            }
        }
        for mac in ended {
            let Some(held) = self.held.get(&mac) else {
                continue;
            };
            let (peer, not_after) = (held.peer, held.not_after);
            self.kernel.remove_peer(&peer).await?;
            // Not held until it is back, so that if adding it fails the next
            // `sync` does.
            self.held.remove(&mac);
            self.kernel.add_peer(&peer).await?;
            self.held.insert(
                mac,
                Held {
                    peer,
                    not_after,
                    handshake: None,
                },
            );
            tracing::debug!(?mac, "wireguard: session ended, peer reset");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder_auth::Keypair;

    /// A kernel that keeps what it was told, and can be made to refuse.
    #[derive(Default)]
    struct Fake {
        own: Option<OwnIdentity>,
        peers: HashMap<[u8; 32], Peer>,
        stamps: HashMap<[u8; 32], HandshakeStamp>,
        adds: usize,
        refuse_adds: bool,
        refuse_removes: bool,
    }

    impl Kernel for Fake {
        type Error = &'static str;

        async fn set_identity(&mut self, own: Option<&OwnIdentity>) -> Result<(), Self::Error> {
            self.own = own.cloned();
            self.peers.clear();
            self.stamps.clear();
            Ok(())
        }

        async fn add_peer(&mut self, peer: &Peer) -> Result<(), Self::Error> {
            if self.refuse_adds {
                return Err("refused");
            }
            self.adds += 1;
            self.peers.insert(peer.public_key, *peer);
            Ok(())
        }

        async fn remove_peer(&mut self, peer: &Peer) -> Result<(), Self::Error> {
            if self.refuse_removes {
                return Err("refused");
            }
            self.peers.remove(&peer.public_key);
            self.stamps.remove(&peer.public_key);
            Ok(())
        }

        async fn last_handshakes(
            &mut self,
        ) -> Result<HashMap<[u8; 32], HandshakeStamp>, Self::Error> {
            Ok(self.stamps.clone())
        }
    }

    fn member(n: u8) -> Member {
        let kp = Keypair::from_seed(&[n; 32]);
        Member {
            mac: kp.derived_mac(),
            ed_pubkey: kp.ed_pubkey(),
            x_pubkey: kp.x_pubkey(),
            not_after: 1000,
        }
    }

    fn mesh(n: u8) -> TrustAnchor {
        TrustAnchor {
            mesh_id: 1,
            root_pubkey: [n; 32],
        }
    }

    fn own(n: u8) -> OwnIdentity {
        OwnIdentity {
            private_key: [n; 32],
            ed_pubkey: Keypair::from_seed(&[n; 32]).ed_pubkey(),
            mesh: mesh(0xAA),
        }
    }

    fn view(members: &[u8]) -> MeshView {
        MeshView {
            own: Some(own(1)),
            members: members.iter().map(|n| member(*n)).collect(),
            revoked: Vec::new(),
            clock: Clocked::At(100),
        }
    }

    fn orchestrator() -> Orchestrator<Fake> {
        Orchestrator::new(Fake::default())
    }

    impl Orchestrator<Fake> {
        /// What the kernel holds and what this side believes must agree.
        fn assert_invariants(&self) {
            let mut believed: Vec<_> = self.peers().map(|p| p.public_key).collect();
            let mut actual: Vec<_> = self.kernel.peers.keys().copied().collect();
            believed.sort_unstable();
            actual.sort_unstable();
            assert_eq!(believed, actual);
        }

        fn has(&self, n: u8) -> bool {
            self.assert_invariants();
            self.kernel.peers.contains_key(&member(n).x_pubkey)
        }
    }

    #[tokio::test]
    async fn a_member_becomes_a_peer_at_its_computed_address() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        let m = member(2);
        assert_eq!(
            o.kernel.peers.get(&m.x_pubkey),
            Some(&Peer {
                mac: m.mac,
                public_key: m.x_pubkey,
                address: addr::tunnel_address(&m.ed_pubkey),
            })
        );
        assert_eq!(o.kernel.own, Some(own(1)));
    }

    #[tokio::test]
    async fn a_node_is_not_its_own_peer() {
        let mut o = orchestrator();
        o.sync(&view(&[1, 2])).await.unwrap();
        assert!(o.has(2));
        assert!(!o.has(1));
    }

    #[tokio::test]
    async fn a_settled_mesh_changes_nothing() {
        let mut o = orchestrator();
        o.sync(&view(&[2, 3])).await.unwrap();
        o.sync(&view(&[3, 2])).await.unwrap();
        assert_eq!(o.kernel.adds, 2);
    }

    #[tokio::test]
    async fn a_revoked_member_is_removed_whether_or_not_it_is_still_listed() {
        for still_listed in [true, false] {
            let mut o = orchestrator();
            o.sync(&view(&[2, 3])).await.unwrap();
            let mut v = view(if still_listed { &[2, 3] } else { &[3] });
            v.revoked = vec![member(2).mac];
            o.sync(&v).await.unwrap();
            assert!(!o.has(2));
            assert!(o.has(3));
        }
    }

    #[tokio::test]
    async fn a_readmitted_member_returns() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        let mut v = view(&[]);
        v.revoked = vec![member(2).mac];
        o.sync(&v).await.unwrap();
        o.sync(&view(&[2])).await.unwrap();
        assert!(o.has(2));
    }

    #[tokio::test]
    async fn an_expired_certificate_ends_the_tunnel() {
        for still_listed in [true, false] {
            let mut o = orchestrator();
            o.sync(&view(&[2])).await.unwrap();
            let mut v = view(if still_listed { &[2] } else { &[] });
            v.clock = Clocked::At(1001);
            o.sync(&v).await.unwrap();
            assert!(!o.has(2));
        }
    }

    #[tokio::test]
    async fn a_renewed_certificate_keeps_the_peer_past_the_old_expiry() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        let mut v = view(&[2]);
        v.members[0].not_after = 5000;
        o.sync(&v).await.unwrap();
        let mut later = view(&[]);
        later.clock = Clocked::At(1001);
        o.sync(&later).await.unwrap();
        assert!(o.has(2));
        assert_eq!(o.kernel.adds, 1, "renewing must not cut the session");
    }

    /// A full certificate cache displaces keys of members that are still good.
    #[tokio::test]
    async fn a_member_the_router_stops_listing_is_kept() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        o.sync(&view(&[])).await.unwrap();
        assert!(o.has(2));
    }

    #[tokio::test]
    async fn changing_mesh_replaces_every_peer() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        let mut v = view(&[3]);
        v.own = Some(OwnIdentity {
            mesh: mesh(0xBB),
            ..own(1)
        });
        o.sync(&v).await.unwrap();
        assert!(!o.has(2));
        assert!(o.has(3));
    }

    /// Revoked itself, or not enrolled yet.
    #[tokio::test]
    async fn a_node_in_no_mesh_has_no_key_and_no_peers() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        let mut v = view(&[2]);
        v.own = None;
        o.sync(&v).await.unwrap();
        o.assert_invariants();
        assert_eq!(o.peers().count(), 0);
        assert_eq!(o.kernel.own, None);
    }

    /// WireGuard would move the first member's entry to the second.
    #[tokio::test]
    async fn a_member_claiming_anothers_key_does_not_displace_it() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        let mut v = view(&[2, 3]);
        v.members[1].x_pubkey = member(2).x_pubkey;
        o.sync(&v).await.unwrap();
        o.assert_invariants();
        assert_eq!(o.kernel.peers[&member(2).x_pubkey].mac, member(2).mac);
    }

    #[tokio::test]
    async fn a_refused_change_is_tried_again() {
        let mut o = orchestrator();
        o.kernel.refuse_adds = true;
        assert!(o.sync(&view(&[2])).await.is_err());
        o.kernel.refuse_adds = false;
        o.sync(&view(&[2])).await.unwrap();
        assert!(o.has(2));

        let mut v = view(&[]);
        v.revoked = vec![member(2).mac];
        o.kernel.refuse_removes = true;
        assert!(o.sync(&v).await.is_err());
        o.kernel.refuse_removes = false;
        o.sync(&v).await.unwrap();
        assert!(!o.has(2));
    }

    #[tokio::test]
    async fn the_peer_table_is_bounded() {
        let mut o = orchestrator();
        let mut v = view(&[]);
        v.members = (0..MAX_PEERS as u16 + 5)
            .map(|n| {
                let mut key = [0u8; 32];
                key[..2].copy_from_slice(&n.to_be_bytes());
                let [hi, lo] = n.to_be_bytes();
                Member {
                    mac: Mac([2, 0, 0, 0, hi, lo]),
                    ed_pubkey: key,
                    x_pubkey: key,
                    not_after: 1000,
                }
            })
            .collect();
        o.sync(&v).await.unwrap();
        o.assert_invariants();
        assert_eq!(o.peers().count(), MAX_PEERS);
    }

    /// Only a session that has run out is reset, and only once.
    #[tokio::test]
    async fn an_ended_session_is_forgotten_and_a_live_one_is_not() {
        let secs = Duration::from_secs;
        let mut o = orchestrator();
        o.sync(&view(&[2, 3])).await.unwrap();
        let (quiet, busy) = (member(2).x_pubkey, member(3).x_pubkey);
        o.kernel.stamps.insert(quiet, (50, 0));
        o.kernel.stamps.insert(busy, (50, 0));
        o.forget_ended_sessions(secs(10)).await.unwrap();
        // The busy peer hands over again. Its clock went backwards, which must
        // still count as news.
        o.kernel.stamps.insert(busy, (40, 0));
        o.forget_ended_sessions(secs(120)).await.unwrap();
        o.forget_ended_sessions(secs(190)).await.unwrap();
        assert_eq!(o.kernel.adds, 2, "180 s exactly is still a session");
        o.forget_ended_sessions(secs(191)).await.unwrap();
        assert_eq!(o.kernel.adds, 3);
        assert!(!o.kernel.stamps.contains_key(&quiet));
        assert!(o.kernel.stamps.contains_key(&busy));
        o.forget_ended_sessions(secs(290)).await.unwrap();
        assert_eq!(o.kernel.adds, 3, "a peer with no session is left alone");
        assert!(o.has(2) && o.has(3));
    }

    #[tokio::test]
    async fn a_peer_lost_while_being_reset_is_added_again() {
        let mut o = orchestrator();
        o.sync(&view(&[2])).await.unwrap();
        o.kernel.stamps.insert(member(2).x_pubkey, (50, 0));
        o.forget_ended_sessions(Duration::ZERO).await.unwrap();
        o.kernel.refuse_adds = true;
        let late = SESSION_LIFETIME + Duration::from_secs(1);
        assert!(o.forget_ended_sessions(late).await.is_err());
        o.kernel.refuse_adds = false;
        o.sync(&view(&[2])).await.unwrap();
        assert!(o.has(2));
    }

    #[test]
    fn the_private_key_is_not_printed() {
        let shown = format!("{:?}", own(7));
        assert!(!shown.contains("7, 7"), "{shown}");
    }
}
