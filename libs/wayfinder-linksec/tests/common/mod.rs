//! A few nodes on one segment, with real certificates and a virtual clock.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::collections::HashMap;
use std::collections::HashSet;

use interfaces::frame::Mac;
use wayfinder_auth::Authority;
use wayfinder_auth::Clocked;
use wayfinder_auth::Keypair;
use wayfinder_auth::MembershipCert;
use wayfinder_auth::TrustAnchor;
use wayfinder_linksec::Entropy;
use wayfinder_linksec::LinkConfig;
use wayfinder_linksec::LinkSec;
use wayfinder_linksec::Membership;
use wayfinder_linksec::Neighbor;
use wayfinder_linksec::Refusal;

pub const RADIO: LinkConfig = LinkConfig {
    refill_ms: 300_000,
    max_frame: 512,
};
pub const BLE: LinkConfig = LinkConfig {
    refill_ms: 300_000,
    max_frame: 270,
};

pub struct Rng(u64);

impl Entropy for Rng {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 >> 24) as u8;
        }
    }
}

pub struct Members {
    pub keypair: Keypair,
    pub cert: MembershipCert,
    pub anchor: TrustAnchor,
    pub cache: HashMap<[u8; 6], Neighbor>,
    pub revoked: HashSet<[u8; 8]>,
    /// The interfaces each cached neighbour's adverts are heard on.
    pub heard: HashSet<(u8, [u8; 6])>,
    pub agreements: Cell<usize>,
    pub verifies: Cell<usize>,
}

impl Membership for Members {
    fn own_cert(&self) -> &MembershipCert {
        &self.cert
    }
    fn neighbor(&self, iface: u8, mac: Mac) -> Option<Neighbor> {
        if !self.heard.contains(&(iface, mac.0)) {
            return None;
        }
        self.cache
            .get(&mac.0)
            .filter(|n| !self.revoked.contains(&n.fingerprint))
            .copied()
    }
    fn verify(&self, cert: &MembershipCert) -> bool {
        self.verifies.set(self.verifies.get() + 1);
        !self.revoked.contains(&cert.fingerprint())
            && self.anchor.verify_cert(cert, Clocked::At(1_000)).is_ok()
    }
    fn agree(&self, x_pubkey: &[u8; 32]) -> Option<[u8; 32]> {
        self.agreements.set(self.agreements.get() + 1);
        self.keypair.pairwise_key(x_pubkey).ok()
    }
    fn admit(&mut self, cert: &MembershipCert, key: [u8; 32]) {
        self.cache.insert(
            cert.node_mac,
            Neighbor {
                fingerprint: cert.fingerprint(),
                key,
            },
        );
    }
}

pub type Sec = LinkSec<Rng, 9, 8>;

/// What receiving a frame gave: the outcome, and the key messages to send.
pub type Heard = (Result<Option<(u16, Vec<u8>)>, Refusal>, Vec<Frame>);

pub struct Node {
    pub mac: Mac,
    pub members: Members,
    pub sec: Sec,
}

/// A key message or data frame on the air.
#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub src: Mac,
    pub dst: Mac,
    pub body: Vec<u8>,
}

pub const MESH: u32 = 7;

pub fn authority() -> Authority {
    Authority::from_seed(&[1; 32], MESH)
}

pub fn node_of(ca: &Authority, id: u8, boot: u64, link: LinkConfig) -> Node {
    let keypair = Keypair::from_seed(&[id; 32]);
    let mac = keypair.derived_mac();
    let cert = ca.issue_cert(mac, keypair.ed_pubkey(), keypair.x_pubkey(), 0, 1_000_000);
    let mut sec = Sec::new(mac, Rng(0x9e37_79b9 ^ (u64::from(id) << 32) ^ boot));
    assert!(sec.enable(0, link));
    Node {
        mac,
        members: Members {
            keypair,
            cert,
            anchor: ca.trust_anchor(),
            cache: HashMap::new(),
            revoked: HashSet::new(),
            heard: HashSet::new(),
            agreements: Cell::new(0),
            verifies: Cell::new(0),
        },
        sec,
    }
}

pub fn node(id: u8) -> Node {
    node_of(&authority(), id, 1, RADIO)
}

impl Node {
    /// What hearing `other`'s adverts teaches: its verified certificate.
    pub fn learn(&mut self, other: &Node) {
        self.learn_on(0, other);
    }

    /// `learn`, from adverts heard on `iface`.
    pub fn learn_on(&mut self, iface: u8, other: &Node) {
        self.members.heard.insert((iface, other.mac.0));
        let cert = other.members.cert;
        let key = self.members.keypair.pairwise_key(&cert.x_pubkey).unwrap();
        self.members.admit(&cert, key);
    }

    pub fn send(&mut self, iface: u8, dst: Mac, payload: &[u8]) -> Frame {
        let mut out = [0u8; 600];
        let n = self
            .sec
            .seal(iface, dst, 0x88B5, payload, &mut out)
            .unwrap();
        Frame {
            src: self.mac,
            dst,
            body: out[..n].to_vec(),
        }
    }

    pub fn broadcast(&mut self, payload: &[u8]) -> Frame {
        self.send(0, Mac::BROADCAST, payload)
    }

    /// Receive on `iface`: the outcome (plaintext copied out) and the replies.
    pub fn hear_on(&mut self, iface: u8, f: &Frame, now: u64) -> Heard {
        let mut scratch = [0u8; 512];
        let mut out = Vec::new();
        let me = self.mac;
        let got = self
            .sec
            .receive(
                &mut self.members,
                iface,
                f.dst,
                f.src,
                &f.body,
                now,
                &mut scratch,
                &mut |dst, body| {
                    out.push(Frame {
                        src: me,
                        dst,
                        body: body.to_vec(),
                    })
                },
            )
            .map(|o| o.map(|o| (o.inner_proto, o.payload.to_vec())));
        (got, out)
    }

    pub fn hear(&mut self, f: &Frame, now: u64) -> Heard {
        self.hear_on(0, f, now)
    }
}

/// `a` broadcasts, `b` asks for the key, and every message of the exchange is
/// delivered. Returns the messages in order.
pub fn exchange(a: &mut Node, b: &mut Node, now: u64) -> Vec<Frame> {
    let first = a.broadcast(b"hello");
    let (got, mut queue) = b.hear(&first, now);
    assert_eq!(got, Err(Refusal::NoSa));
    let mut seen = Vec::new();
    while !queue.is_empty() {
        let f = queue.remove(0);
        let to = if f.dst == a.mac { &mut *a } else { &mut *b };
        let (got, replies) = to.hear(&f, now);
        assert_eq!(got, Ok(None), "key message refused");
        seen.push(f);
        queue.extend(replies);
    }
    seen
}

/// Two nodes that know each other's certificates.
pub fn pair() -> (Node, Node) {
    let (mut a, mut b) = (node(2), node(3));
    a.learn(&b);
    b.learn(&a);
    (a, b)
}
