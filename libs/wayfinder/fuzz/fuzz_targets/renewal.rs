//! Fuzz the mesh renewal exchange's two remote inputs (design 24): a `RenewReq`
//! body at the authority ([`OgmAuth::verify_renewal_request`], and
//! [`OgmAuth::handle_renew_req`] which wraps it) and a `RenewReply` body at the
//! node that asked ([`OgmAuth::ingest_renew_reply`]).
//!
//! The first input byte picks the entry point (bits 1-2) and how the rest is
//! used (bit 0): raw, or as a patch over the genuine message, which reaches the
//! signature checks with every field altered. Either way the property is the
//! same: nothing but the genuine message is accepted.
#![no_main]

use core::time::Duration;

use libfuzzer_sys::fuzz_target;
use wayfinder::auth::OgmAuth;
use wayfinder::wayfinder_auth::Clocked;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;
use wayfinder_auth::SessionEntropy;

/// The member seeded `seed`, certified from 0 to 1000 so a renewal can move
/// its window forward.
fn member(authority: &Authority, seed: u8) -> (OgmAuth, Keypair) {
    let kp = Keypair::from_seed(&[seed; 32]);
    let cert = authority.issue_cert(kp.derived_mac(), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
    let mut auth = OgmAuth::new(
        Keypair::from_seed(&[seed; 32]),
        cert,
        authority.trust_anchor(),
    );
    auth.set_time(Duration::from_secs(100), Clocked::At(100));
    auth.seed_session(SessionEntropy::from_random_bytes([seed; 32]));
    (auth, kp)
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
    // `a` renews through `b`.
    let (mut a, a_kp) = member(&authority, 2);
    let (mut b, b_kp) = member(&authority, 3);
    a.set_renewal_authority(Some(&b_kp.ed_pubkey()));

    let mut request = [0u8; 512];
    let len = a
        .build_renewal_request(&mut request)
        .expect("a has an authority and a session");
    let request = &request[..len];
    let a_mac = a_kp.derived_mac();

    let mut scratch = [0u8; 512];
    match (mode >> 1) % 3 {
        0 => {
            let body = body(mode & 1 == 1, data, request, &mut scratch);
            let verified = b.verify_renewal_request(body);
            assert_eq!(verified.is_some(), body == request);
            assert!(verified.is_none_or(|v| v.mac == a_mac));
        }
        1 => {
            let body = body(mode & 1 == 1, data, request, &mut scratch);
            b.handle_renew_req(body);
            let taken = b.take_renewal_request();
            assert_eq!(taken.is_some(), body == request);
            assert!(taken.is_none_or(|v| v.mac == a_mac));
        }
        _ => {
            let renewed = authority
                .issue_cert(a_mac, a_kp.ed_pubkey(), a_kp.x_pubkey(), 50, 2000)
                .to_bytes();
            let body = body(mode & 1 == 1, data, &renewed, &mut scratch);
            // Parsed as a certificate prefix, so trailing bytes are ignored.
            let genuine = body.get(..renewed.len()) == Some(&renewed[..]);
            assert_eq!(a.ingest_renew_reply(body), genuine);
            assert_eq!(a.take_renewed_cert().is_some(), genuine);
        }
    }
});
