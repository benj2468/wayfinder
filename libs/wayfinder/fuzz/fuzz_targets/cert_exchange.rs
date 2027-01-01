//! Fuzz the certificate exchange's two remote inputs (design 01 §3): a
//! `CertReq` body at the originator it names ([`OgmAuth::verify_cert_request`])
//! and a `CertReply` body at the node that asked ([`OgmAuth::ingest_cert_reply`]).
//!
//! The first input byte picks the message (bit 1) and how the rest is used
//! (bit 0): raw, or as a patch over the genuine message, which reaches the
//! signature checks with every field altered. Random bytes alone never have
//! the one length a request accepts. Either way the property is the same:
//! nothing but the genuine message is accepted.
#![no_main]

use core::time::Duration;

use interfaces::frame::Mac;
use libfuzzer_sys::fuzz_target;
use wayfinder::auth::OgmAuth;
use wayfinder::wayfinder_auth::Clocked;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;
use wayfinder_auth::MembershipCert;
use wayfinder_auth::SessionEntropy;

/// The member seeded `seed`, its address and its certificate's bytes.
fn member(authority: &Authority, seed: u8) -> (OgmAuth, Mac, [u8; MembershipCert::SERIALIZED_LEN]) {
    let kp = Keypair::from_seed(&[seed; 32]);
    let mac = kp.derived_mac();
    let cert = authority.issue_cert(mac, kp.ed_pubkey(), kp.x_pubkey(), 0, u64::MAX);
    let bytes = cert.to_bytes();
    let mut auth = OgmAuth::new(kp, cert, authority.trust_anchor());
    auth.set_time(Duration::from_secs(100), Clocked::At(100));
    auth.seed_session(SessionEntropy::from_random_bytes([seed; 32]));
    (auth, mac, bytes)
}

/// `data` itself, or `data` XORed over `genuine` and written into `scratch`.
fn body<'a>(patch: bool, data: &'a [u8], genuine: &[u8], scratch: &'a mut [u8]) -> &'a [u8] {
    if !patch {
        return data;
    }
    let scratch = &mut scratch[..genuine.len()];
    scratch.copy_from_slice(genuine);
    for (byte, patch) in scratch.iter_mut().zip(data) {
        *byte ^= patch;
    }
    scratch
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    // `a` asks for `b`'s certificate.
    let (mut a, _, _) = member(&authority, 2);
    let (mut b, b_mac, b_cert) = member(&authority, 3);

    let mut request = [0u8; 512];
    let len = a
        .build_cert_request(b_mac, [0; 8], b_mac, &mut request)
        .expect("a fresh node has a request budget");
    let request = &request[..len];

    let mut scratch = [0u8; 512];
    if mode & 2 == 0 {
        let body = body(mode & 1 == 1, data, request, &mut scratch);
        assert_eq!(b.verify_cert_request(body).is_some(), body == request);
    } else {
        // A reply is parsed as a certificate prefix, so trailing bytes are
        // ignored: it is the prefix that must be genuine.
        let body = body(mode & 1 == 1, data, &b_cert, &mut scratch);
        let genuine = body.get(..b_cert.len()) == Some(&b_cert[..]);
        assert_eq!(a.ingest_cert_reply(body), genuine);
    }
});
