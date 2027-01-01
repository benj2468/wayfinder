//! Fuzz [`WgKeyMsg::parse`] and [`SignedWgKey::verify`]: the key swap's parser
//! of remote bytes (design 70 §6), then the signature check a receiver runs
//! against the sender's certificate. An accepted key must be the signer's own.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wayfinder_auth::Keypair;
use wayfinder_auth::VerifiedCert;
use wayfinder_auth::WgKeyMsg;

const MESH: u32 = 0xABCD;

fuzz_target!(|data: &[u8]| {
    let kp = Keypair::from_seed(&[1; 32]);
    let cert = VerifiedCert {
        mac: kp.derived_mac(),
        ed_pubkey: kp.ed_pubkey(),
        x_pubkey: kp.x_pubkey(),
        not_before: 0,
        not_after: u64::MAX,
        admin: false,
        viewer: false,
        user: false,
        member: true,
    };
    let Ok(msg) = WgKeyMsg::parse(data) else {
        return;
    };
    assert_eq!(msg.encode()[..], data[..], "parse is not exact");
    let (WgKeyMsg::Req(key) | WgKeyMsg::Ans(key)) = msg;
    if let Ok(wg) = key.verify(MESH, &cert) {
        assert_eq!(wg, kp.wg_pubkey(), "accepted a key the signer never signed");
    }
});
