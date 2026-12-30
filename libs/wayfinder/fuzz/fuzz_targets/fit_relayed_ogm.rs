//! Fuzz [`fit_relayed_ogm`], which shortens an OGM in place before a relay
//! passes it on. On a mesh without authentication nobody has checked those bytes.
//!
//! The first input byte picks how the rest is used, because random bytes alone
//! never hold a certificate of the one length it accepts: raw, or as a patch
//! over a genuine signed OGM that has a certificate and multicast groups. The
//! next two pick the limit.
//!
//! What must hold, whatever the bytes: the result fits the limit, nothing the
//! originator signed changes, and an OGM that cannot fit is left as it was,
//! because the caller offers the same buffer to its next link.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wayfinder::auth::OgmAuth;
use wayfinder::auth::fit_relayed_ogm;
use wayfinder::batman::wire::BATMAN_VERSION;
use wayfinder::batman::wire::BatmanOgmPacket;
use wayfinder::batman::wire::BatmanPacketType;
use wayfinder::batman::wire::TvlvType;
use wayfinder::batman::wire::find_tvlv;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;

const OGM_HDR: usize = size_of::<BatmanOgmPacket>();
/// Where the header's `tvlv_len` is, its last field and the only one that may change.
const TVLV_LEN_AT: usize = OGM_HDR - 2;

/// A signed OGM with a certificate that names two multicast groups.
fn genuine() -> &'static [u8] {
    static OGM: OnceLock<Vec<u8>> = OnceLock::new();
    OGM.get_or_init(|| {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[2; 32]);
        let mac = kp.derived_mac();
        let cert = authority.issue_cert(mac, kp.ed_pubkey(), kp.x_pubkey(), 0, u64::MAX);
        let mut auth: OgmAuth = OgmAuth::new(kp, cert, authority.trust_anchor());

        let groups = [
            [TvlvType::Mcast.as_u8(), 1, 0, 12].as_slice(),
            &[0x01, 0x00, 0x5e, 0, 0, 1, 0x01, 0x00, 0x5e, 0, 0, 2],
        ]
        .concat();
        let mut ogm = vec![0u8; 512];
        ogm[0] = BatmanPacketType::Ogm.as_u8();
        ogm[1] = BATMAN_VERSION;
        ogm[2] = 50;
        ogm[7] = 1;
        ogm[8..14].copy_from_slice(&mac.0);
        ogm[TVLV_LEN_AT + 1] = groups.len() as u8;
        ogm[OGM_HDR..][..groups.len()].copy_from_slice(&groups);
        let len = auth
            .augment_ogm(0, &mut ogm, OGM_HDR + groups.len())
            .expect("room to sign");
        ogm.truncate(len);
        for record in [TvlvType::Mcast, TvlvType::Cert, TvlvType::OgmSig] {
            assert!(find_tvlv(&ogm[OGM_HDR..], record).is_some());
        }
        ogm
    })
}

/// Whether the header's `tvlv_len` is the length of what follows it.
fn length_is_right(ogm: &[u8]) -> bool {
    ogm.len() >= OGM_HDR
        && u16::from_be_bytes([ogm[TVLV_LEN_AT], ogm[TVLV_LEN_AT + 1]]) as usize
            == ogm.len() - OGM_HDR
}

fuzz_target!(|data: &[u8]| {
    let [mode, limit_hi, limit_lo, data @ ..] = data else {
        return;
    };
    let before = if mode & 1 == 0 {
        data.to_vec()
    } else {
        let mut ogm = genuine().to_vec();
        ogm.iter_mut().zip(data).for_each(|(b, d)| *b ^= d);
        ogm
    };
    let limit = u16::from_be_bytes([*limit_hi, *limit_lo]) as usize % (before.len() + 1);

    let mut after = before.clone();
    let Some(len) = fit_relayed_ogm(&mut after, limit) else {
        assert_eq!(after, before, "refused, but changed");
        return;
    };
    assert!(len <= limit, "{len} bytes do not fit {limit}");
    let after = &after[..len];
    if len == before.len() {
        assert_eq!(after, before, "it fitted, but changed");
        return;
    }
    assert_eq!(after[..TVLV_LEN_AT], before[..TVLV_LEN_AT]);
    assert_eq!(
        find_tvlv(&after[OGM_HDR..], TvlvType::OgmSig),
        find_tvlv(&before[OGM_HDR..], TvlvType::OgmSig),
        "the signature changed"
    );
    if length_is_right(&before) {
        assert!(length_is_right(after), "tvlv_len is wrong");
    }
});
