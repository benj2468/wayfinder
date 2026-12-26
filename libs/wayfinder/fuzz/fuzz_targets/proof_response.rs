//! Fuzz the next-hop proof exchange's two remote inputs: a challenge's nonce
//! ([`OgmAuth::answer_challenge`]) and a response's body
//! ([`OgmAuth::verify_challenge_response`], design 36 §4.3).
//!
//! The first input byte picks how the rest is used, because random bytes alone
//! never have the one length the body parser accepts: raw, or as a patch over
//! the genuine answer to the outstanding challenge, which reaches the tag check
//! with every field altered. Either way the property is the same: nothing but
//! the genuine answer proves the neighbour.
#![no_main]

use core::time::Duration;

use interfaces::frame::Mac;
use libfuzzer_sys::fuzz_target;
use wayfinder::auth::CHALLENGE_NONCE_LEN;
use wayfinder::auth::OgmAuth;
use wayfinder::auth::OgmVerdict;
use wayfinder::batman::wire::BATMAN_VERSION;
use wayfinder::batman::wire::BatmanOgmPacket;
use wayfinder::batman::wire::BatmanPacketType;
use wayfinder::wayfinder_auth::Clocked;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;
use wayfinder_auth::SessionEntropy;

/// The member seeded `seed`, and its address.
fn member(authority: &Authority, seed: u8) -> (OgmAuth, Mac) {
    let kp = Keypair::from_seed(&[seed; 32]);
    let mac = kp.derived_mac();
    let cert = authority.issue_cert(mac, kp.ed_pubkey(), kp.x_pubkey(), 0, u64::MAX);
    let mut auth = OgmAuth::new(kp, cert, authority.trust_anchor());
    auth.set_time(Duration::from_secs(100), Clocked::At(100));
    auth.seed_session(SessionEntropy::from_random_bytes([seed; 32]));
    (auth, mac)
}

/// Have `to` verify one signed OGM of `from`'s, so it holds `from`'s key.
fn admit(from: &mut OgmAuth, from_mac: Mac, to: &mut OgmAuth) {
    const OGM_HDR: usize = size_of::<BatmanOgmPacket>();
    let mut ogm = [0u8; 512];
    ogm[0] = BatmanPacketType::Ogm.as_u8();
    ogm[1] = BATMAN_VERSION;
    ogm[2] = 50;
    ogm[7] = 1;
    ogm[8..14].copy_from_slice(&from_mac.0);
    let len = from
        .augment_ogm(0, &mut ogm, OGM_HDR)
        .expect("room to sign");
    assert_eq!(to.verify_ogm(&ogm[..len]), OgmVerdict::Verified);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    let (mut a, a_mac) = member(&authority, 2);
    let (mut b, b_mac) = member(&authority, 3);
    admit(&mut a, a_mac, &mut b);
    admit(&mut b, b_mac, &mut a);

    let answered = a.answer_challenge(b_mac, data).is_some();
    assert_eq!(answered, data.len() == CHALLENGE_NONCE_LEN);

    // A first answer only starts the neighbour's delivery count, so it is the
    // second that can be credited (design 36 §4.4).
    let nonce = b.issue_challenge(a_mac).expect("a is admitted");
    let first = a.answer_challenge(b_mac, &nonce).expect("b is admitted");
    assert_eq!(
        b.verify_challenge_response(a_mac, &first, false),
        Some(false)
    );

    let nonce = b.issue_challenge(a_mac).expect("a is admitted");
    let genuine = a.answer_challenge(b_mac, &nonce).expect("b is admitted");
    let mut patched = genuine;
    let body: &[u8] = if mode & 1 == 0 {
        data
    } else {
        for (byte, patch) in patched.iter_mut().zip(data) {
            *byte ^= patch;
        }
        &patched
    };
    assert_eq!(
        b.verify_challenge_response(a_mac, body, false),
        (body == genuine).then_some(true)
    );
});
