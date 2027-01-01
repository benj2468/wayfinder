//! A node that accepts any certificate, so the fuzzer reaches past the trust
//! checks into the parsers and the state machine.

use interfaces::frame::Mac;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;
use wayfinder_auth::MembershipCert;
use wayfinder_linksec::Entropy;
use wayfinder_linksec::LinkConfig;
use wayfinder_linksec::LinkSec;
use wayfinder_linksec::Membership;
use wayfinder_linksec::Neighbor;

struct Zeros;

impl Entropy for Zeros {
    fn fill(&mut self, out: &mut [u8]) {
        out.fill(0);
    }
}

struct Anyone(MembershipCert);

impl Membership for Anyone {
    fn own_cert(&self) -> &MembershipCert {
        &self.0
    }
    fn neighbor(&self, _iface: u8, _mac: Mac) -> Option<Neighbor> {
        Some(Neighbor {
            fingerprint: [0; 8],
            key: [0; 32],
        })
    }
    fn verify(&self, _cert: &MembershipCert) -> bool {
        true
    }
    fn agree(&self, _x_pubkey: &[u8; 32]) -> Option<[u8; 32]> {
        Some([0; 32])
    }
    fn admit(&mut self, _cert: &MembershipCert, _key: [u8; 32]) {}
}

/// Longer than any message, so over-length bodies are tried too.
const MAX_BODY: usize = 300;

/// Feed `data`, split into frames at each big-endian length, to one node. The first
/// frame that parses as a data frame leaves a request outstanding, so later
/// ones can answer it. `control` forces the TCI's control bit.
pub fn run(mut data: &[u8], control: bool) {
    let me = Mac([2, 0, 0, 0, 0, 1]);
    let peer = Mac([2, 0, 0, 0, 0, 2]);
    let keys = Keypair::from_seed(&[1; 32]);
    let cert =
        Authority::from_seed(&[2; 32], 1).issue_cert(me, keys.ed_pubkey(), keys.x_pubkey(), 0, 1);
    let mut members = Anyone(cert);
    let mut sec: LinkSec<Zeros, 2, 2> = LinkSec::new(me, Zeros);
    sec.enable(
        0,
        LinkConfig {
            refill_ms: 1,
            max_frame: 270,
        },
    );
    let mut now = 0;
    while let Some((&len, rest)) = data.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(len)).min(MAX_BODY);
        let (frame, rest) = rest.split_at(len.min(rest.len()));
        data = rest;
        now += 10_000;
        let mut body = [0u8; MAX_BODY];
        let body = &mut body[..frame.len()];
        body.copy_from_slice(frame);
        if let Some(tci) = body.first_mut() {
            *tci = if control { *tci | 0x10 } else { *tci & !0x10 };
        }
        let mut scratch = [0u8; MAX_BODY];
        let _ = sec.receive(
            &mut members,
            0,
            me,
            peer,
            body,
            now,
            &mut scratch,
            &mut |_, _| {},
        );
    }
}
