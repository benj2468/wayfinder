//! Hop-by-hop encryption across a mesh (design 70 §3.3, wf-b7rd).

use std::cell::RefCell;
use std::rc::Rc;

use wayfinder::link::LinkSpeed;
use wayfinder::linksec::Mode;
use wayfinder::linksec::PROTOCOL;
use wayfinder_auth::Authority;

use super::*;
use crate::switch::TapConfig;

fn encrypt(node: &mut TestRouter, seed: u8, mode: Mode) {
    node.router_mut().enable_encryption([seed; 32], mode);
}

/// Record every frame any node puts on any switch.
fn sniff(h: &mut TestHarness) -> Rc<RefCell<Vec<Vec<u8>>>> {
    let seen = Rc::new(RefCell::new(Vec::new()));
    for switch in h.switches.values_mut() {
        for id in switch.port_ids() {
            let seen = Rc::clone(&seen);
            let tap = TapConfig::new(move |meta| {
                if meta.direction == crate::Direction::ToSwitch {
                    seen.borrow_mut().push(meta.data.to_vec());
                }
                true
            });
            switch.add_tap(id, tap).unwrap();
        }
    }
    seen
}

fn carries(frames: &[Vec<u8>], needle: &[u8]) -> bool {
    frames
        .iter()
        .any(|f| f.windows(needle.len()).any(|w| w == needle))
}

fn sealed(frames: &[Vec<u8>]) -> usize {
    frames
        .iter()
        .filter(|f| f.get(12..14) == Some(&PROTOCOL.to_be_bytes()[..]))
        .count()
}

fn send_and_settle(h: &mut TestHarness, from: &str, dst: Mac, payload: &[u8]) {
    h.get_machine_mut(from).send_local(dst, payload);
    h.settle();
}

fn delivered(h: &TestHarness, at: &str, payload: &[u8]) -> usize {
    h.get_machine(at)
        .local_deliveries()
        .iter()
        .filter(|f| f.ends_with(payload))
        .count()
}

/// A converged, authenticated line of three, each node encrypting.
fn encrypted_line(mode: Mode) -> TestHarness {
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    let mut h = authed_line_of_three(&authority);
    for (i, name) in ["machine1", "machine2", "machine3"].iter().enumerate() {
        encrypt(h.get_machine_mut(name), 10 + i as u8, mode);
    }
    h
}

/// The first frame under an unheld key is lost and asks for it, so a line of
/// three needs one broadcast for each hop.
fn warm_up(h: &mut TestHarness) {
    let m1 = h.get_machine("machine1").ident;
    let m3 = h.get_machine("machine3").ident;
    for _ in 0..2 {
        send_and_settle(h, "machine1", Mac::BROADCAST, b"warm-up");
        send_and_settle(h, "machine1", m3, b"warm-up");
        send_and_settle(h, "machine3", m1, b"warm-up");
    }
}

#[test]
fn a_relayed_broadcast_is_unreadable_on_every_link_and_delivered_once() {
    setup();
    let mut h = encrypted_line(Mode::Strict);
    warm_up(&mut h);
    let wire = sniff(&mut h);

    send_and_settle(&mut h, "machine1", Mac::BROADCAST, b"top secret");

    assert!(!carries(&wire.borrow(), b"top secret"));
    assert!(sealed(&wire.borrow()) >= 2, "sealed on each hop");
    for name in ["machine2", "machine3"] {
        assert_eq!(delivered(&h, name, b"top secret"), 1, "{name}");
    }
}

#[test]
fn a_relayed_unicast_is_sealed_hop_by_hop() {
    setup();
    let mut h = encrypted_line(Mode::Strict);
    warm_up(&mut h);
    let m3 = h.get_machine("machine3").ident;
    let wire = sniff(&mut h);

    send_and_settle(&mut h, "machine1", m3, b"top secret");

    assert!(!carries(&wire.borrow(), b"top secret"));
    assert_eq!(delivered(&h, "machine3", b"top secret"), 1);
}

#[test]
fn another_meshs_broadcast_is_refused_at_the_first_hop() {
    setup();
    let mut h = simple_pair();
    let ours = Authority::from_seed(&[1; 32], 0xABCD);
    let theirs = Authority::from_seed(&[2; 32], 0xABCD);
    enable_auth(h.get_machine_mut("machine1"), &ours, 0);
    enable_auth(h.get_machine_mut("machine2"), &theirs, 1);
    encrypt(h.get_machine_mut("machine1"), 1, Mode::Strict);
    encrypt(h.get_machine_mut("machine2"), 2, Mode::Strict);
    converge_at(&mut h, Duration::from_secs(1));
    let wire = sniff(&mut h);

    for _ in 0..3 {
        send_and_settle(&mut h, "machine1", Mac::BROADCAST, b"ours only");
    }

    assert_eq!(delivered(&h, "machine2", b"ours only"), 0);
    assert_eq!(
        sealed(&wire.borrow()),
        3,
        "no key is asked of, or given to, another mesh"
    );
}

#[test]
fn an_outsiders_plain_broadcast_is_refused_in_both_modes_until_it_has_sealed() {
    for (mode, want) in [(Mode::Strict, 0), (Mode::Check, 1)] {
        setup();
        let mut h = simple_pair();
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        enable_auth(h.get_machine_mut("machine2"), &authority, 1);
        encrypt(h.get_machine_mut("machine2"), 2, mode);
        // machine1 has no certificate and encrypts nothing.
        send_and_settle(&mut h, "machine1", Mac::BROADCAST, b"plain");
        assert_eq!(delivered(&h, "machine2", b"plain"), want, "{mode:?}");
    }
}

/// machine3 does not encrypt: machine2 counts its plain broadcast on the
/// interface it came in by, let in under `check` and refused under `strict`.
#[test]
fn inbound_plain_user_data_is_counted_on_its_ingress_interface() {
    for (mode, accepted, refused) in [(Mode::Check, 1, 0), (Mode::Strict, 0, 1)] {
        setup();
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut h = authed_line_of_three(&authority);
        for (i, name) in ["machine1", "machine2"].iter().enumerate() {
            encrypt(h.get_machine_mut(name), 10 + i as u8, mode);
        }
        // Else it floods the frame back to machine2 on the other interface.
        h.disconnect_machine("machine1");
        send_and_settle(&mut h, "machine3", Mac::BROADCAST, b"plain");
        let router = h.get_machine("machine2").router();
        let counts = |i| {
            let l = router.encryption_link(i);
            (l.plain_frames_accepted, l.frames_refused)
        };
        assert_eq!(counts(0), (0, 0), "{mode:?}");
        assert_eq!(counts(1), (accepted, refused), "{mode:?}");
    }
}

#[test]
fn check_mode_refuses_plain_from_a_node_that_has_sealed() {
    setup();
    let mut h = encrypted_line(Mode::Check);
    warm_up(&mut h);
    let m1 = h.get_machine("machine1").ident;
    let (mut comms, _) = h.add_switch_port("switch1");
    let bcast = {
        let mut buf = [0u8; 256];
        let router = h.get_machine_mut("machine1").router_mut();
        let f = router
            .handle_local(
                Duration::from_secs(200),
                Mac::BROADCAST,
                b"forged",
                &mut buf,
            )
            .unwrap();
        crate::test_router::build_frame(m1, f.dst, f.protocol, f.payload)
    };
    comms.egress.try_send(bcast).unwrap();
    h.settle();
    assert_eq!(delivered(&h, "machine2", b"forged"), 0);
    assert!(h.get_machine("machine2").router().encryption_refused() > 0);
    let router = h.get_machine("machine2").router();
    let per_link: u32 = (0..router.num_interfaces())
        .map(|i| router.encryption_link(i).frames_refused)
        .sum();
    assert_eq!(per_link, router.encryption_refused());
    let held: u32 = (0..router.num_interfaces())
        .map(|i| router.encryption_link(i).keys_held)
        .sum();
    assert!(held > 0);
    assert_eq!(held as usize, router.encryption_keys_held());
    while comms.ingress.try_recv().is_ok() {}
}

#[test]
fn a_silent_mesh_sends_nothing_extra() {
    setup();
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    let run = |encrypting: bool| {
        let mut h = authed_line_of_three(&authority);
        if encrypting {
            for (i, name) in ["machine1", "machine2", "machine3"].iter().enumerate() {
                encrypt(h.get_machine_mut(name), i as u8, Mode::Strict);
            }
        }
        let wire = sniff(&mut h);
        for secs in 5..25 {
            converge_at(&mut h, Duration::from_secs(secs * 40));
        }
        let frames = wire.borrow();
        assert_eq!(sealed(&frames), 0);
        (frames.len(), frames.iter().map(Vec::len).sum::<usize>())
    };
    assert_eq!(run(true), run(false));
}

#[test]
fn revoking_a_neighbour_changes_the_keys_it_held() {
    setup();
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    let mut h = encrypted_line(Mode::Strict);
    warm_up(&mut h);
    let before = h.get_machine("machine2").router().encryption_key_id(0);
    assert!(before.is_some());
    let held = h.get_machine("machine2").router().encryption_keys_held();
    let m3 = h.get_machine("machine3").ident;

    let record = authority.revoke(m3, 50, 1_000_000);
    let node = h.get_machine_mut("machine2");
    assert!(
        node.router_mut()
            .ingest_revocation(&record, Duration::from_secs(200))
    );

    let router = h.get_machine("machine2").router();
    assert_ne!(router.encryption_key_id(0), before);
    assert!(router.encryption_keys_held() < held, "its key is dropped");
}

#[test]
fn two_revocations_a_minute_apart_leave_every_broadcast_readable() {
    setup();
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    let mut h = encrypted_line(Mode::Strict);
    for name in ["machine1", "machine2", "machine3"] {
        let router = h.get_machine_mut(name).router_mut();
        router.set_link_speed(0, LinkSpeed::Slow);
        router.set_link_speed(1, LinkSpeed::Slow);
    }
    warm_up(&mut h);

    // Two members neither of which has been seen here.
    for (n, at) in [(8u8, 200u64), (9, 260)] {
        let record = authority.revoke(mac(n), 50, 1_000_000);
        for name in ["machine1", "machine2", "machine3"] {
            let router = h.get_machine_mut(name).router_mut();
            assert!(router.ingest_revocation(&record, Duration::from_secs(at)));
        }
        // An OGM round, as a running mesh has: a key is asked only of a
        // neighbour heard lately.
        converge_at(&mut h, Duration::from_secs(at));
        let text = [b"after revocation ".as_slice(), &[b'0' + n]].concat();
        for _ in 0..3 {
            send_and_settle(&mut h, "machine1", Mac::BROADCAST, &text);
        }
        for name in ["machine2", "machine3"] {
            assert!(delivered(&h, name, &text) > 0, "{name} after {n}");
        }
    }
}

#[test]
fn forged_frames_cost_no_more_than_the_budget() {
    setup();
    let mut h = encrypted_line(Mode::Strict);
    h.get_machine_mut("machine2")
        .router_mut()
        .set_link_speed(0, LinkSpeed::Slow);
    let m1 = h.get_machine("machine1").ident;
    let m2 = h.get_machine("machine2").ident;
    let (comms, _) = h.add_switch_port("switch1");
    let wire = sniff(&mut h);

    // Sealed-looking frames under key ids nobody holds, in a member's name and
    // in a stranger's.
    // Twenty seconds in all, so a request could be repeated every five were
    // the budget not spent, and no neighbour goes unheard too long to be asked.
    for id in 0..100u32 {
        let mut body = vec![0x20];
        body.extend_from_slice(&id.to_be_bytes());
        body.extend_from_slice(&[0; 40]);
        for src in [m1, mac(99)] {
            let f = crate::test_router::build_frame(src, Mac::BROADCAST, PROTOCOL, &body);
            comms.egress.try_send(f).unwrap();
        }
        h.clock += Duration::from_millis(200);
        h.settle();
    }

    let asked = wire
        .borrow()
        .iter()
        .filter(|f| f.get(6..12) == Some(&m2.0[..]))
        .filter(|f| f.get(12..14) == Some(&PROTOCOL.to_be_bytes()[..]))
        .count();
    assert_eq!(asked, 1, "machine2 asks once, for the one member it hears");

    // An honest node still gets its keys.
    send_and_settle(&mut h, "machine3", Mac::BROADCAST, b"honest");
    send_and_settle(&mut h, "machine3", Mac::BROADCAST, b"honest");
    assert!(delivered(&h, "machine2", b"honest") > 0);
}

#[test]
fn a_key_is_forgotten_when_its_neighbours_adverts_time_out() {
    setup();
    let mut h = encrypted_line(Mode::Strict);
    warm_up(&mut h);
    let held = h.get_machine("machine2").router().encryption_keys_held();
    h.disconnect_machine("machine3");
    age_out(&mut h);
    assert!(h.get_machine("machine2").router().encryption_keys_held() < held);
}

/// A neighbour spent its answer on this node before the reboot, so it answers
/// again only once its radio budget refills, five minutes later.
#[test]
fn a_rebooted_node_is_keyed_again_once_the_answer_budgets_refill() {
    setup();
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    let mut h = encrypted_line(Mode::Strict);
    warm_up(&mut h);
    h.disconnect_machine("machine2");
    h.reconnect_machine("machine2");
    let relay = h.get_machine_mut("machine2");
    seed_session(relay, 2);
    enable_auth_unseeded(relay, &authority, 1);
    encrypt(relay, 99, Mode::Strict);
    for secs in 9..13 {
        converge_at(&mut h, Duration::from_secs(secs * 40));
    }
    warm_up(&mut h);

    for (from, to) in [("machine1", "machine3"), ("machine3", "machine1")] {
        send_and_settle(&mut h, from, Mac::BROADCAST, b"back again");
        assert_eq!(delivered(&h, to, b"back again"), 1, "{from} to {to}");
    }
}

/// An authenticated pair where machine1 runs `check` and machine2 encrypts
/// only when `peer` names a mode.
fn upgrading_pair(peer: Option<Mode>) -> TestHarness {
    let authority = Authority::from_seed(&[1; 32], 0xABCD);
    let mut h = simple_pair();
    enable_auth(h.get_machine_mut("machine1"), &authority, 0);
    enable_auth(h.get_machine_mut("machine2"), &authority, 1);
    encrypt(h.get_machine_mut("machine1"), 1, Mode::Check);
    if let Some(mode) = peer {
        encrypt(h.get_machine_mut("machine2"), 2, mode);
    }
    for secs in 1..6 {
        converge_at(&mut h, Duration::from_secs(secs));
    }
    h
}

#[test]
fn check_mode_sends_plain_to_a_neighbour_that_does_not_encrypt() {
    setup();
    let mut h = upgrading_pair(None);
    for (from, to) in [("machine1", "machine2"), ("machine2", "machine1")] {
        let peer = h.get_machine(to).ident;
        for (dst, text) in [(Mac::BROADCAST, b"to all".as_slice()), (peer, b"to one")] {
            let text = [from.as_bytes(), text].concat();
            send_and_settle(&mut h, from, dst, &text);
            assert_eq!(delivered(&h, to, &text), 1, "{from} to {to} at {dst:?}");
        }
    }
    assert!(h.get_machine("machine1").router().encryption_sent_plain() > 0);
    let router = h.get_machine("machine1").router();
    assert_eq!(
        router.encryption_link(0).plain_frames_sent,
        router.encryption_sent_plain(),
        "counted on the interface it left by"
    );
    assert_eq!(router.encryption_link(1).plain_frames_sent, 0);
}

#[test]
fn check_mode_stops_sending_plain_once_its_neighbours_encrypt() {
    setup();
    let mut h = upgrading_pair(Some(Mode::Check));
    let peers = ["machine1", "machine2"].map(|n| h.get_machine(n).ident);
    // The warm-up goes both ways, so nothing is lost while the keys cross.
    for round in 0..3u8 {
        for (i, (from, to)) in [("machine1", "machine2"), ("machine2", "machine1")]
            .into_iter()
            .enumerate()
        {
            for dst in [Mac::BROADCAST, peers[1 - i]] {
                let text = [from.as_bytes(), &[b'0' + round, dst.0[5]]].concat();
                send_and_settle(&mut h, from, dst, &text);
                assert_eq!(
                    delivered(&h, to, &text),
                    1,
                    "{from} round {round} to {dst:?}"
                );
            }
        }
    }
    let sent_plain = h.get_machine("machine1").router().encryption_sent_plain();
    let wire = sniff(&mut h);
    send_and_settle(&mut h, "machine1", Mac::BROADCAST, b"top secret");
    send_and_settle(&mut h, "machine1", peers[1], b"top secret too");
    assert!(!carries(&wire.borrow(), b"top secret"));
    assert_eq!(
        h.get_machine("machine1").router().encryption_sent_plain(),
        sent_plain
    );
    assert_eq!(delivered(&h, "machine2", b"top secret"), 1);
}
