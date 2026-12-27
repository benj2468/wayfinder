//! The wait before a re-flood, seen from outside the router (design 61).

use std::vec::Vec;

use batman::EMIT_TTL;
use batman::wire::BATMAN_VERSION;
use batman::wire::BatmanOgmEchoPacket;
use batman::wire::BatmanOgmPacket;
use batman::wire::BatmanPacketType;
use batman::wire::ETH_P_BATMAN;
use core::time::Duration;
use interfaces::frame::LinkFrame;
use interfaces::frame::Mac;
use interfaces::link::LinkMetrics;
use wayfinder_auth::Authority;
use wayfinder_auth::Clocked;
use wayfinder_auth::Keypair;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::CentralRouter;
use crate::auth::OgmAuth;
use crate::features::LinkFeatures;
use crate::link::LinkSpeed;
use crate::reflood::HELD_ECHOES;
use crate::reflood::HELD_OGM_LEN;
use crate::reflood::HELD_REFLOODS;

const I_MIN: Duration = Duration::from_secs(1);

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn frame(src: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(Mac::BROADCAST.as_bytes());
    f.extend_from_slice(mac(src).as_bytes());
    f.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// `orig`'s OGM `seqno` as sent by `src`, `hops` re-floods from its origin.
fn ogm(orig: u8, src: u8, seqno: u32, hops: u8, tq: u8, tail: &[u8]) -> Vec<u8> {
    let header = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: EMIT_TTL - hops,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(orig),
        reserved: 0,
        tq,
        tvlv_len: (tail.len() as u16).to_be(),
    };
    let mut payload = header.as_bytes().to_vec();
    payload.extend_from_slice(tail);
    frame(src, &payload)
}

/// Feed one frame, returning the payload the router wants sent at once.
fn rx(r: &mut CentralRouter, now: Duration, idx: usize, frame: &[u8]) -> Option<Vec<u8>> {
    let mut tx = [0u8; 2048];
    let frame = LinkFrame::ref_from_bytes(frame).unwrap();
    r.handle_frame_with_metrics(now, idx, frame, LinkMetrics::default(), &mut tx, &mut ())
        .forward
        .map(|f| f.payload.to_vec())
}

fn is_ogm(payload: &[u8]) -> bool {
    payload[0] == BatmanPacketType::Ogm.as_u8()
}

fn header(payload: &[u8]) -> BatmanOgmPacket {
    BatmanOgmPacket::read_from_prefix(payload).unwrap().0
}

/// A router (node 1) on links of `speeds`, whose neighbours 2 and 3 have shown
/// that they hear it.
fn paced(speeds: &[LinkSpeed]) -> CentralRouter {
    let mut r = CentralRouter::new(mac(1));
    for (idx, speed) in speeds.iter().enumerate() {
        r.configure_interface_ogm(idx, I_MIN, I_MIN * 8, Duration::ZERO);
        r.set_link_speed(idx, *speed);
    }
    let mut tx = [0u8; 2048];
    let sent = header(r.poll(Duration::ZERO, 0, &mut tx).unwrap().payload).seqno;
    r.on_interface_emitted(0, Duration::ZERO);
    for n in [2, 3] {
        let echo = BatmanOgmEchoPacket {
            packet_type: BatmanPacketType::OgmEcho.as_u8(),
            version: BATMAN_VERSION,
            orig: mac(1),
            seqno: sent,
        };
        rx(&mut r, Duration::ZERO, 0, &ogm(n, n, 1, 0, 255, &[]));
        rx(&mut r, Duration::ZERO, 0, &frame(n, echo.as_bytes()));
    }
    r.pace_refloods();
    r
}

/// The echo answering node `n`'s OGM `seqno`.
fn echo_of(n: u8, seqno: u32) -> Vec<u8> {
    BatmanOgmEchoPacket {
        packet_type: BatmanPacketType::OgmEcho.as_u8(),
        version: BATMAN_VERSION,
        orig: mac(n),
        seqno: seqno.to_be(),
    }
    .as_bytes()
    .to_vec()
}

/// Everything that leaves by `now`, as `(interface, payload)`.
fn drain(r: &mut CentralRouter, now: Duration) -> Vec<(usize, Vec<u8>)> {
    let mut tx = [0u8; 2048];
    let mut out = Vec::new();
    while let Some((idx, f)) = r.poll_reflood(now, &mut tx) {
        assert_eq!(f.dst, Mac::BROADCAST);
        assert_eq!(f.protocol, ETH_P_BATMAN);
        out.push((idx, f.payload.to_vec()));
    }
    out
}

#[test]
fn without_a_driver_that_services_them_refloods_leave_at_once() {
    let mut r = paced(&[LinkSpeed::Slow]);
    r.refloods.enabled = false;
    let sent = rx(&mut r, ms(10), 0, &ogm(2, 2, 2, 0, 255, &[])).unwrap();
    assert!(is_ogm(&sent));
    assert_eq!(r.next_reflood_after(ms(10)), None);
}

#[test]
fn a_reflood_waits_then_leaves_once() {
    let mut r = paced(&[LinkSpeed::Slow]);
    assert_eq!(rx(&mut r, ms(1010), 0, &ogm(2, 2, 2, 0, 255, &[])), None);
    let wait = r.next_reflood_after(ms(1010)).unwrap();
    assert!(wait <= I_MIN / 4, "{wait:?}");
    if wait > Duration::ZERO {
        assert!(drain(&mut r, ms(1010) + wait - Duration::from_nanos(1)).is_empty());
    }
    let sent = drain(&mut r, ms(1010) + wait);
    assert_eq!(sent.len(), 1);
    assert_eq!(header(&sent[0].1).orig, mac(2));
    assert_eq!(header(&sent[0].1).ttl, EMIT_TTL - 1);
    assert_eq!(r.next_reflood_after(ms(1500)), None);
    assert!(drain(&mut r, ms(5000)).is_empty());
}

/// Two nodes that hear one OGM at the same instant are the whole bug.
#[test]
fn two_nodes_draw_different_waits_round_after_round() {
    let wait = |n: u8| {
        let mut r = CentralRouter::new(mac(n));
        r.configure_interface_ogm(0, I_MIN, I_MIN, Duration::ZERO);
        r.set_link_speed(0, LinkSpeed::Slow);
        let window = r.reflood_window(0);
        (0..100)
            .map(|_| {
                assert!(r.refloods.hold(Duration::ZERO, &[0; 24], 1, &[window; 8]));
                let at = r.refloods.next_due().unwrap();
                r.refloods.clear();
                at.as_micros() as i64
            })
            .collect::<Vec<_>>()
    };
    let window = (I_MIN / 4).as_micros() as i64;
    let near = wait(1)
        .iter()
        .zip(wait(2))
        .filter(|(a, b)| (*a - b).abs() < window / 20)
        .count();
    // Two uniform draws land within a twentieth of the window of each other
    // about one time in ten.
    assert!(near < 25, "{near} of 100 rounds nearly coincide");
}

#[test]
fn the_window_follows_the_link_and_never_passes_a_quarter_of_i_min() {
    let r = paced(&[LinkSpeed::Slow, LinkSpeed::Medium, LinkSpeed::Fast]);
    assert_eq!(r.reflood_window(0), I_MIN / 4);
    assert!(r.reflood_window(1) < r.reflood_window(0));
    assert!(r.reflood_window(2) < r.reflood_window(1));
    assert_eq!(r.reflood_window(3), Duration::ZERO, "no such interface");
}

#[test]
fn each_interface_waits_for_itself() {
    let mut r = paced(&[LinkSpeed::Slow, LinkSpeed::Fast]);
    let [slow, fast] = [0, 1].map(|idx| r.reflood_window(idx));
    let mut apart = 0;
    for seqno in 2..30 {
        let now = I_MIN * seqno;
        assert_eq!(rx(&mut r, now, 0, &ogm(2, 2, seqno, 0, 255, &[])), None);
        let early = drain(&mut r, now + fast);
        assert!(early.iter().any(|(idx, _)| *idx == 1));
        let rest = drain(&mut r, now + slow);
        apart += rest.len();
        assert_eq!(early.len() + rest.len(), 2);
    }
    assert!(apart > 20, "the slow link waited longer only {apart} times");
}

#[test]
fn a_reflood_describes_the_route_when_it_leaves() {
    let mut r = paced(&[LinkSpeed::Slow]);
    // Node 9, first through 3 and then, while that waits, better through 2.
    assert_eq!(rx(&mut r, ms(10), 0, &ogm(9, 3, 7, 3, 100, &[])), None);
    let better = rx(&mut r, ms(10), 0, &ogm(9, 2, 7, 1, 200, &[]));
    assert_eq!(better, None, "one copy goes out, not two");
    let sent = drain(&mut r, ms(400));
    assert_eq!(sent.len(), 1);
    let size = size_of::<BatmanOgmPacket>();
    assert_eq!(batman::wire::prev_sender(&sent[0].1[size..]), Some(mac(2)));
    assert_eq!(header(&sent[0].1).tq, 190);
}

/// A TQ learned from an older number must not be sent out as this one's.
#[test]
fn a_reflood_does_not_claim_an_older_copys_tq() {
    let mut r = paced(&[LinkSpeed::Slow]);
    rx(&mut r, ms(10), 0, &ogm(9, 2, 6, 1, 200, &[]));
    drain(&mut r, ms(400));
    rx(&mut r, ms(1000), 0, &ogm(9, 3, 7, 3, 100, &[]));
    let sent = drain(&mut r, ms(1400));
    assert_eq!(header(&sent[0].1).tq, 90);
}

#[test]
fn a_held_reflood_answers_a_direct_copy_that_follows() {
    let mut r = paced(&[LinkSpeed::Slow]);
    assert_eq!(rx(&mut r, ms(10), 0, &ogm(2, 3, 7, 1, 200, &[])), None);
    assert_eq!(
        rx(&mut r, ms(10), 0, &ogm(2, 2, 7, 0, 255, &[])),
        None,
        "the re-flood will be the echo"
    );
    let sent = drain(&mut r, ms(400));
    assert_eq!(sent.len(), 1);
    // The hop count the originator takes as proof.
    assert_eq!(header(&sent[0].1).ttl, EMIT_TTL - 1);
}

#[test]
fn a_direct_copy_after_the_reflood_left_is_still_echoed() {
    let mut r = paced(&[LinkSpeed::Slow]);
    rx(&mut r, ms(10), 0, &ogm(2, 3, 7, 1, 200, &[]));
    drain(&mut r, ms(400));
    assert_eq!(rx(&mut r, ms(400), 0, &ogm(2, 2, 7, 0, 255, &[])), None);
    assert_eq!(drain(&mut r, ms(800)), [(0, echo_of(2, 7))]);
}

#[test]
fn a_full_queue_sends_the_next_one_at_once() {
    let mut r = paced(&[LinkSpeed::Slow]);
    for n in 0..HELD_REFLOODS as u8 {
        assert_eq!(rx(&mut r, ms(10), 0, &ogm(10 + n, 2, 1, 1, 200, &[])), None);
    }
    assert_eq!(r.refloods_unheld(), 0);
    let sent = rx(&mut r, ms(10), 0, &ogm(50, 2, 1, 1, 200, &[])).unwrap();
    assert!(is_ogm(&sent));
    assert_eq!(r.refloods_unheld(), 1);
    assert_eq!(drain(&mut r, ms(400)).len(), HELD_REFLOODS);
}

#[test]
fn an_ogm_too_long_to_hold_leaves_at_once() {
    let mut r = paced(&[LinkSpeed::Slow]);
    // One record of a type nobody knows, which a relay passes on whole.
    let mut tail = std::vec![0xee, 1, 0, 0];
    tail.resize(4 + HELD_OGM_LEN, 0);
    let len = (HELD_OGM_LEN as u16).to_be_bytes();
    tail[2..4].copy_from_slice(&len);
    let sent = rx(&mut r, ms(10), 0, &ogm(9, 2, 1, 1, 200, &tail)).unwrap();
    assert!(is_ogm(&sent));
    assert_eq!(r.refloods_unheld(), 1);
}

#[test]
fn a_route_lost_during_the_wait_is_not_announced() {
    let mut r = paced(&[LinkSpeed::Slow]);
    rx(&mut r, ms(10), 0, &ogm(9, 2, 1, 1, 200, &[]));
    r.batman.revoke_originators([mac(9)].into_iter());
    assert!(drain(&mut r, ms(400)).is_empty());
    assert_eq!(r.next_reflood_after(ms(400)), None);
}

#[test]
fn a_link_that_sends_no_ogms_gets_no_reflood() {
    let mut r = paced(&[LinkSpeed::Slow, LinkSpeed::Slow]);
    rx(&mut r, ms(1010), 0, &ogm(2, 2, 2, 0, 255, &[]));
    // Turned off while the re-flood waits.
    r.set_link_features(
        1,
        LinkFeatures {
            tx_ogm: false,
            ..LinkFeatures::default()
        },
    );
    let sent = drain(&mut r, ms(1400));
    assert_eq!(sent.iter().map(|(idx, _)| *idx).collect::<Vec<_>>(), [0]);
}

/// Such a link's originators are never advertised, so only the echo waits.
#[test]
fn an_ogm_heard_where_no_data_can_go_is_echoed_not_reflooded() {
    let mut r = paced(&[LinkSpeed::Slow]);
    r.set_link_features(
        0,
        LinkFeatures {
            tx_data: false,
            ..LinkFeatures::default()
        },
    );
    assert_eq!(rx(&mut r, ms(10), 0, &ogm(2, 2, 2, 0, 255, &[])), None);
    assert_eq!(drain(&mut r, ms(400)), [(0, echo_of(2, 2))]);
}

/// Before any neighbour is known to hear this node, every answer to an OGM is
/// an echo. If those left at once they would collide like re-floods, and no
/// route would ever form.
#[test]
fn an_echo_waits_too_and_leaves_on_every_interface() {
    let mut r = CentralRouter::new(mac(1));
    for idx in 0..2 {
        r.configure_interface_ogm(idx, I_MIN, I_MIN, Duration::ZERO);
        r.set_link_speed(idx, LinkSpeed::Slow);
    }
    r.pace_refloods();
    assert_eq!(rx(&mut r, ms(10), 1, &ogm(2, 2, 1, 0, 255, &[])), None);
    let wait = r.next_reflood_after(ms(10)).unwrap();
    assert!(wait < I_MIN / 4, "{wait:?}");
    assert_eq!(drain(&mut r, ms(10) + wait).len(), 1);
    drain(&mut r, ms(10) + I_MIN / 4);
    assert_eq!(r.next_reflood_after(ms(500)), None);

    rx(&mut r, ms(1010), 1, &ogm(2, 2, 2, 0, 255, &[]));
    let mut sent = drain(&mut r, ms(1500));
    sent.sort();
    assert_eq!(sent, [(0, echo_of(2, 2)), (1, echo_of(2, 2))]);
}

/// A neighbour on two of this node's interfaces numbers its OGMs across both,
/// and an echo proves only the interface its number left on. So neither may
/// push the other out.
#[test]
fn two_ogms_from_one_neighbour_are_both_echoed() {
    let mut r = CentralRouter::new(mac(1));
    for idx in 0..2 {
        r.configure_interface_ogm(idx, I_MIN, I_MIN, Duration::ZERO);
        r.set_link_speed(idx, LinkSpeed::Slow);
    }
    r.pace_refloods();
    assert_eq!(rx(&mut r, ms(10), 0, &ogm(2, 2, 1, 0, 255, &[])), None);
    assert_eq!(rx(&mut r, ms(10), 1, &ogm(2, 2, 2, 0, 255, &[])), None);
    let mut sent = drain(&mut r, ms(400));
    sent.sort();
    let [first, second] = [1, 2].map(|seqno| echo_of(2, seqno));
    let mut both = Vec::from([
        (0, first.clone()),
        (1, first),
        (0, second.clone()),
        (1, second),
    ]);
    both.sort();
    assert_eq!(sent, both);
}

#[test]
fn an_echo_that_finds_no_room_leaves_at_once() {
    let mut r = CentralRouter::new(mac(1));
    r.configure_interface_ogm(0, I_MIN, I_MIN, Duration::ZERO);
    r.set_link_speed(0, LinkSpeed::Slow);
    r.pace_refloods();
    for n in 0..HELD_ECHOES as u8 {
        assert_eq!(
            rx(&mut r, ms(10), 0, &ogm(10 + n, 10 + n, 1, 0, 255, &[])),
            None
        );
    }
    let sent = rx(&mut r, ms(10), 0, &ogm(50, 50, 1, 0, 255, &[]));
    assert_eq!(sent, Some(echo_of(50, 1)));
    assert_eq!(r.refloods_unheld(), 1);
}

// --- With authentication -----------------------------------------------------

/// Run `test` with room for several routers, which a test thread's stack lacks.
fn roomy(test: fn()) {
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(test)
        .expect("thread")
        .join()
        .expect("no panic");
}

/// Node `n` of `authority`'s mesh. Its address follows from its key.
fn member(authority: &Authority, n: u8) -> CentralRouter {
    let kp = Keypair::from_seed(&[n; 32]);
    let id = kp.derived_mac();
    let cert = authority.issue_cert(id, kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
    let mut auth = OgmAuth::new(kp, cert, authority.trust_anchor());
    auth.set_time(Duration::from_secs(100), Clocked::At(100));
    let mut r = CentralRouter::new(id);
    r.configure_interface_ogm(0, I_MIN, I_MIN, Duration::ZERO);
    r.set_link_speed(0, LinkSpeed::Slow);
    r.set_auth(auth);
    r
}

/// `payload` in a broadcast frame from `src`.
fn signed_frame(src: Mac, payload: &[u8]) -> Vec<u8> {
    let mut f = frame(0, payload);
    f[6..12].copy_from_slice(src.as_bytes());
    f
}

/// The signed OGM `a` sends, announcing `groups` multicast groups.
fn signed_ogm(a: &mut CentralRouter, groups: u8) -> Vec<u8> {
    let groups: Vec<_> = (0..groups).map(|n| Mac([1, 0, 0x5e, 0, 0, n])).collect();
    a.set_local_mcast_groups(ms(10), &groups);
    let mut tx = [0u8; 2048];
    a.poll(ms(10), 0, &mut tx).unwrap().payload.to_vec()
}

/// What a signed re-flood says is still what its originator signed after its
/// wait: the relay rewrites only its own stamp and the fields outside the
/// signature. The next node, which drops anything unsigned, learns the route.
#[test]
fn a_signed_ogm_with_its_certificate_waits_and_still_verifies() {
    roomy(|| {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let [mut a, mut b, mut c] = [1, 2, 3].map(|n| member(&authority, n));
        let (a_mac, b_mac) = (a.self_ident(), b.self_ident());
        b.pace_refloods();
        b.batman.note_proven(ms(10), a_mac, 0);

        let sent = signed_ogm(&mut a, 0);
        assert_eq!(rx(&mut b, ms(10), 0, &signed_frame(a_mac, &sent)), None);
        assert_eq!(b.refloods_unheld(), 0);
        let mut out = drain(&mut b, ms(400));
        let (_, reflood) = out.pop().unwrap();
        assert!(out.is_empty());

        assert_eq!(header(&reflood).orig, a_mac);
        rx(&mut c, ms(400), 0, &signed_frame(b_mac, &reflood));
        assert_eq!(c.originator_count(), 1);
        // The check above can fail: one changed byte of the signed part does it.
        let mut forged = reflood;
        let seqno = core::mem::offset_of!(BatmanOgmPacket, seqno);
        forged[seqno + 3] ^= 1;
        let mut d = member(&authority, 4);
        rx(&mut d, ms(400), 0, &signed_frame(b_mac, &forged));
        assert_eq!(d.originator_count(), 0);
    });
}

/// What fits in [`HELD_OGM_LEN`] beside a certificate and a signature. Design
/// 61 §4 states these limits.
#[test]
fn a_signed_ogm_waits_with_up_to_four_multicast_groups() {
    roomy(|| {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        for (groups, waits) in [(4, true), (5, false)] {
            let [mut a, mut b] = [1, 2].map(|n| member(&authority, n));
            let a_mac = a.self_ident();
            b.pace_refloods();
            b.batman.note_proven(ms(10), a_mac, 0);
            let sent = signed_ogm(&mut a, groups);
            let now = rx(&mut b, ms(10), 0, &signed_frame(a_mac, &sent));
            assert_eq!(now.is_none(), waits, "{groups} groups");
        }
    });
}

/// A relay drops the revocations from an OGM it passes on (design 68 §3.1), on
/// both ways out: from the queue, and at once when the OGM is too long to wait.
/// What is left still verifies. With a full certificate and no group it also fits
/// BLE's 270 B frame, however many revocations it came with (wf-233).
#[test]
fn a_reflooded_ogm_carries_no_revocation() {
    const BLE_FRAME: usize = 270;
    const LINK_HEADER: usize = 14;
    roomy(|| {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        for (revoked, groups, waits) in [(1, 0, true), (4, 0, true), (1, 5, false)] {
            let case = std::format!("{revoked} revoked, {groups} groups");
            let [mut a, mut b, mut c] = [1, 2, 3].map(|n| member(&authority, n));
            let (a_mac, b_mac) = (a.self_ident(), b.self_ident());
            b.pace_refloods();
            b.batman.note_proven(ms(10), a_mac, 0);
            for n in 0..revoked {
                let record = authority.revoke(mac(100 + n), 50, 1000);
                assert!(a.ingest_revocation(&record, ms(10)));
            }

            // `a` hears that `b` lacks them.
            let without = signed_ogm(&mut b, 0);
            rx(&mut a, ms(10), 0, &signed_frame(b_mac, &without));
            let sent = signed_ogm(&mut a, groups);
            assert_eq!(revocations_in(&sent), usize::from(revoked), "{case}");
            let now = rx(&mut b, ms(10), 0, &signed_frame(a_mac, &sent));
            assert_eq!(now.is_none(), waits, "{case}");
            let reflood = now.unwrap_or_else(|| drain(&mut b, ms(400)).pop().unwrap().1);

            assert_eq!(header(&reflood).orig, a_mac, "{case}");
            assert_eq!(revocations_in(&reflood), 0, "{case}");
            if groups == 0 {
                assert!(LINK_HEADER + reflood.len() <= BLE_FRAME, "{case}");
            }
            rx(&mut c, ms(400), 0, &signed_frame(b_mac, &reflood));
            assert_eq!(c.originator_count(), 1, "{case}");
            // The relay read them before it dropped them.
            let held = b.auth().unwrap().revoked_macs().count();
            assert_eq!(held, usize::from(revoked), "{case}");
        }
    });
}

/// How many revocation records the OGM `payload` carries.
fn revocations_in(payload: &[u8]) -> usize {
    let tail = &payload[core::mem::size_of::<BatmanOgmPacket>()..];
    batman::wire::iter_tvlv(tail, batman::wire::TvlvType::Revoke).count()
}

/// Node 9 through 2, re-flooded, after which 2's path gets worse and 3's copy
/// of the same OGM arrives, `offered` high. The next hop that leaves node 1.
fn after_reflood(paced_refloods: bool, offered: u8) -> Option<Mac> {
    let mut r = paced(&[LinkSpeed::Slow]);
    r.refloods.enabled = paced_refloods;
    let at_once = rx(&mut r, ms(10), 0, &ogm(9, 2, 7, 1, 200, &[]));
    let sent = at_once.unwrap_or_else(|| drain(&mut r, ms(400)).remove(0).1);
    assert_eq!(header(&sent).tq, 190);
    rx(&mut r, ms(500), 0, &ogm(9, 2, 7, 1, 100, &[]));
    rx(&mut r, ms(500), 0, &ogm(9, 3, 7, 3, offered, &[]));
    r.batman.next_hop(ms(500), mac(9))
}

/// 3 offered no more than node 1 advertised, so its route may run through
/// node 1 (design 47 §11).
#[test]
fn a_router_holds_to_the_next_hop_it_reflooded() {
    for paced_refloods in [true, false] {
        assert_eq!(after_reflood(paced_refloods, 190), Some(mac(2)));
        assert_eq!(after_reflood(paced_refloods, 191), Some(mac(3)));
    }
}

/// While the re-flood waits, nobody has been told anything yet.
#[test]
fn a_waiting_reflood_holds_nothing() {
    let mut r = paced(&[LinkSpeed::Slow]);
    rx(&mut r, ms(10), 0, &ogm(9, 2, 7, 1, 200, &[]));
    rx(&mut r, ms(10), 0, &ogm(9, 2, 7, 1, 100, &[]));
    rx(&mut r, ms(10), 0, &ogm(9, 3, 7, 3, 190, &[]));
    assert_eq!(r.batman.next_hop(ms(10), mac(9)), Some(mac(3)));
}

/// The next number is a new round, and the best path is free to change.
#[test]
fn a_new_ogm_lets_go_of_the_next_hop() {
    let mut r = paced(&[LinkSpeed::Slow]);
    rx(&mut r, ms(10), 0, &ogm(9, 2, 7, 1, 100, &[]));
    drain(&mut r, ms(400));
    rx(&mut r, ms(1000), 0, &ogm(9, 3, 8, 3, 120, &[]));
    assert_eq!(r.batman.next_hop(ms(1000), mac(9)), Some(mac(3)));
}
