//! Whatever arrives from the mesh or the host, sealed or not, must not panic.
#![no_main]

use core::time::Duration;

use libfuzzer_sys::fuzz_target;
use wayfinder_auth::Authority;
use wayfinder_auth::Clocked;
use wayfinder_auth::Keypair;
use wayfinder_auth::VerifiedCert;
use wayfinder_encrypt::Encryptor;
use wayfinder_encrypt::MeshView;
use wayfinder_encrypt::Mode;
use wayfinder_encrypt::OwnIdentity;

fn cert(authority: &Authority, seed: u8) -> VerifiedCert {
    let k = Keypair::from_seed(&[seed; 32]);
    let cert = authority.issue_cert(k.derived_mac(), k.ed_pubkey(), k.x_pubkey(), 0, 1000);
    authority
        .trust_anchor()
        .verify_cert(&cert, Clocked::At(1))
        .unwrap()
}

fn node(authority: &Authority, own: u8, peer: u8) -> Encryptor {
    let mut e = Encryptor::new(
        cert(authority, own).mac,
        Mode::Check,
        Duration::from_secs(1),
    )
    .ipv4_range(std::net::Ipv4Addr::new(10, 64, 0, 0));
    e.sync(&MeshView {
        own: Some(OwnIdentity {
            seed: [own; 32],
            mesh: authority.trust_anchor(),
        }),
        members: vec![cert(authority, peer)],
    });
    e
}

fuzz_target!(|data: &[u8]| {
    let Some((&select, data)) = data.split_first() else {
        return;
    };
    let authority = Authority::from_seed(&[1; 32], 7);
    let mut a = node(&authority, 2, 3);
    let mut b = node(&authority, 3, 2);
    let (own, peer) = (cert(&authority, 2).mac, cert(&authority, 3).mac);
    let now = Duration::from_secs(1);

    // With `select & 1`, swap keys first, so that A has B's key and the
    // WireGuard parsers are reached.
    if select & 1 == 1 {
        let mut hello = peer.0.to_vec();
        hello.extend(own.0);
        hello.extend([0x12, 0x34]);
        for request in a.from_host(now, &hello).mesh {
            for answer in b.from_mesh(now, &request).mesh {
                a.from_mesh(now, &answer);
            }
        }
    }

    // The data as a whole frame, then as the payload of each kind from B.
    let mut frames = vec![data.to_vec()];
    for ethertype in [0x88B6u16, 0x0806, 0x0800, 0x86DD, 0x8100] {
        for dst in [own.0, [0xff; 6]] {
            let mut f = dst.to_vec();
            f.extend(peer.0);
            f.extend(ethertype.to_be_bytes());
            f.extend(data);
            frames.push(f);
        }
    }
    for f in frames {
        a.from_mesh(now, &f);
        a.from_host(now, &f);
    }
    a.tick(Duration::from_secs(20));
});
