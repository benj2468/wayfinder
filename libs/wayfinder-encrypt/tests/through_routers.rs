//! Two engines with real routers between them: whatever the engine writes to
//! the mesh goes in at one router's host side, crosses a relay, and what the
//! far router delivers is handed back to the far engine.

#![expect(
    clippy::unwrap_used,
    reason = "test fixtures: a fixed topology and certificates"
)]

use std::time::Duration;

use interfaces::frame::Mac;
use wayfinder::config::Config;
use wayfinder::config::LinkConfig;
use wayfinder_auth::Authority;
use wayfinder_auth::Clocked;
use wayfinder_auth::Keypair;
use wayfinder_auth::VerifiedCert;
use wayfinder_encrypt::Encryptor;
use wayfinder_encrypt::MeshView;
use wayfinder_encrypt::Mode;
use wayfinder_encrypt::OwnIdentity;
use wayfinder_encrypt::ToMesh;
use wayfinder_test::driver::TestConfig;
use wayfinder_test::driver::TestHarness;
use wayfinder_test::driver::TestMachineConfig;
use wayfinder_test::driver::TestSwitchConfig;

/// The harness keys machine `i` with seed `i + 1`; these are machines 2 and 3,
/// with machine 1 the relay between them.
const NAMES: [&str; 2] = ["machine2", "machine3"];
const SEEDS: [u8; 2] = [2, 3];

fn authority() -> Authority {
    Authority::from_seed(&[1; 32], 7)
}

fn cert(seed: u8) -> VerifiedCert {
    let authority = authority();
    let k = Keypair::from_seed(&[seed; 32]);
    let cert = authority.issue_cert(k.derived_mac(), k.ed_pubkey(), k.x_pubkey(), 0, 1000);
    authority
        .trust_anchor()
        .verify_cert(&cert, Clocked::At(1))
        .unwrap()
}

fn engine(seed: u8) -> Encryptor {
    let mut e = Encryptor::new(cert(seed).mac, Mode::Strict, Duration::from_secs(1));
    e.sync(&MeshView {
        own: Some(OwnIdentity {
            seed: [seed; 32],
            mesh: authority().trust_anchor(),
        }),
        members: SEEDS.iter().map(|s| cert(*s)).collect(),
    });
    e
}

fn line() -> TestHarness {
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::shared("left"));
    config.switches.push(TestSwitchConfig::shared("right"));
    for (name, links) in [
        ("machine1", vec!["left", "right"]),
        ("machine2", vec!["left"]),
        ("machine3", vec!["right"]),
    ] {
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links: links.into_iter().map(LinkConfig::test).collect(),
                ..Default::default()
            },
        });
    }
    let mut h = config.validate().unwrap();
    for round in [1, 3, 8, 20] {
        h.converge(Duration::from_secs(round));
    }
    h
}

struct Pair {
    h: TestHarness,
    engines: [Encryptor; 2],
    /// How many of each router's deliveries were already handed on.
    seen: [usize; 2],
    /// What each engine gave its host.
    host: [Vec<Vec<u8>>; 2],
    /// Sealed data messages that went in at a router.
    addressed: usize,
}

impl Pair {
    fn forward(&mut self, i: usize, frames: Vec<ToMesh>) {
        for f in frames {
            let dst = match f.to {
                Some(to) => {
                    self.addressed += 1;
                    to
                }
                None => Mac(f.bytes[..6].try_into().unwrap()),
            };
            self.h
                .get_machine_mut(NAMES[i])
                .send_local_eth(dst, &f.bytes);
        }
    }

    fn run(&mut self) {
        for _ in 0..50 {
            self.h.settle();
            let mut moved = false;
            for i in 0..2 {
                let got = self.h.get_machine(NAMES[i]).local_deliveries();
                for frame in &got[self.seen[i]..] {
                    moved = true;
                    let out = self.engines[i].from_mesh(self.h.clock, frame);
                    self.host[i].extend(out.host);
                    self.forward(i, out.mesh);
                }
                self.seen[i] = got.len();
            }
            if !moved {
                return;
            }
        }
        panic!("the engines never went quiet");
    }

    fn send(&mut self, i: usize, payload: &[u8]) -> Vec<u8> {
        let (me, peer) = (cert(SEEDS[i]).mac, cert(SEEDS[1 - i]).mac);
        let frame = [&peer.0[..], &me.0, &0x1234u16.to_be_bytes(), payload].concat();
        let out = self.engines[i].from_host(self.h.clock, &frame);
        self.forward(i, out.mesh);
        self.run();
        frame
    }
}

/// Key swap, handshake and data, each way, through a relay: every frame
/// arrives as it was sent, and the data went in as sealed messages.
#[test]
fn a_sealed_exchange_crosses_a_relay() {
    let mut p = Pair {
        h: line(),
        engines: [engine(SEEDS[0]), engine(SEEDS[1])],
        seen: [0; 2],
        host: [Vec::new(), Vec::new()],
        addressed: 0,
    };
    let to_b = p.send(0, b"from a, in the clear nowhere");
    assert_eq!(p.host[1], vec![to_b]);
    let to_a = p.send(1, b"from b");
    assert_eq!(p.host[0], vec![to_a]);
    // The shortest there is.
    let empty = p.send(0, &[]);
    assert_eq!(p.host[1].last(), Some(&empty));
    assert!(p.addressed >= 3, "{} sealed data messages", p.addressed);
    // The relay forwarded them and kept none.
    assert!(p.h.get_machine("machine1").local_deliveries().is_empty());
    for e in &p.engines {
        assert_eq!(e.stats().unopened, 0);
    }
}
