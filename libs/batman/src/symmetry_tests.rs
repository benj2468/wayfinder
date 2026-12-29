//! Design 30: an open mesh only routes over links it has seen work both ways.

use core::time::Duration;

use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use zerocopy::FromBytes;

use crate::BatmanEngine;
use crate::MAX_MISSED_ECHOES;
use crate::wire::BATMAN_VERSION;
use crate::wire::ETH_P_BATMAN;

type Engine = BatmanEngine<8, 2>;

/// `OgmEcho`'s wire tag, spelled as a byte so the test pins the wire.
const ECHO: u8 = 0x0e;

/// Where an OGM's TQ sits on the wire.
const OGM_TQ: usize = 15;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

fn frame(src: Mac, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&Mac::BROADCAST.0);
    data.extend_from_slice(&src.0);
    data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    data.extend_from_slice(payload);
    data
}

/// Hand `payload` from neighbour `src` to `engine`; returns the reply payload,
/// empty when nothing is to be sent.
fn rx(engine: &mut Engine, at_ms: u64, src: Mac, payload: &[u8]) -> Vec<u8> {
    let data = frame(src, payload);
    let parsed = LinkFrame::ref_from_prefix(&data).unwrap().0;
    let mut tx = [0u8; 256];
    let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
    engine_rx(engine, at_ms, parsed, &mut reply);
    if reply.protocol == 0 {
        Vec::new()
    } else if reply.payload[0] == ECHO {
        // The caller sends an echo at its fixed length.
        reply.payload[..12].to_vec()
    } else {
        let tail = u16::from_be_bytes([reply.payload[16], reply.payload[17]]) as usize;
        reply.payload[..18 + tail].to_vec()
    }
}

fn engine_rx(
    engine: &mut Engine,
    at_ms: u64,
    parsed: &LinkFrame,
    reply: &mut LinkFrameDataMut<'_>,
) {
    let at = Duration::from_millis(at_ms);
    engine.handle_rx(at, parsed, None, reply, &mut ());
}

/// Emit `engine`'s own OGM on interface `iface`.
fn emit(engine: &mut Engine, at_ms: u64, iface: usize) -> Vec<u8> {
    let now = Duration::from_millis(at_ms);
    let mut tx = [0u8; 256];
    let ogm = engine
        .produce_periodic_broadcast(now, &mut tx)
        .unwrap()
        .to_vec();
    engine.on_interface_emitted(iface, now);
    ogm
}

/// Two engines `a` (MAC 1) and `b` (MAC 2), `a` having just heard `b`'s OGM.
fn heard_once() -> (Engine, Engine) {
    let mut a = Engine::new(mac(1));
    let mut b = Engine::new(mac(2));
    let ogm = emit(&mut b, 0, 0);
    rx(&mut a, 10, mac(2), &ogm);
    (a, b)
}

#[test]
fn a_neighbour_that_never_echoes_is_not_routed_to() {
    let (mut a, mut b) = heard_once();
    for round in 1..4u64 {
        emit(&mut a, round * 1000, 0);
        let ogm = emit(&mut b, round * 1000 + 1, 0);
        rx(&mut a, round * 1000 + 10, mac(2), &ogm);
    }
    assert_eq!(a.next_hop(Duration::from_millis(3020), mac(2)), None);
}

#[test]
fn two_neighbours_that_hear_each_other_converge_from_cold() {
    let mut a = Engine::new(mac(1));
    let mut b = Engine::new(mac(2));
    let from_a = emit(&mut a, 0, 0);
    let from_b = emit(&mut b, 0, 0);
    let reply_b = rx(&mut b, 10, mac(1), &from_a);
    let reply_a = rx(&mut a, 10, mac(2), &from_b);
    assert!(!reply_a.is_empty() && !reply_b.is_empty());
    rx(&mut a, 20, mac(2), &reply_b);
    rx(&mut b, 20, mac(1), &reply_a);
    let now = Duration::from_millis(30);
    assert_eq!(a.next_hop(now, mac(2)), Some(mac(2)));
    assert_eq!(b.next_hop(now, mac(1)), Some(mac(1)));
}

#[test]
fn a_relay_with_no_route_echoes_a_direct_ogm_once() {
    let mut a = Engine::new(mac(1));
    let mut b = Engine::new(mac(2));
    let ogm = emit(&mut b, 0, 0);
    let echo = rx(&mut a, 10, mac(2), &ogm);
    let mut expected = vec![ECHO, BATMAN_VERSION];
    expected.extend_from_slice(&mac(2).0);
    expected.extend_from_slice(&1u32.to_be_bytes());
    assert_eq!(echo, expected);
    assert!(rx(&mut a, 20, mac(2), &ogm).is_empty(), "answered once");
}

fn echo_of(orig: Mac, seqno: u32) -> Vec<u8> {
    let mut p = vec![ECHO, BATMAN_VERSION];
    p.extend_from_slice(&orig.0);
    p.extend_from_slice(&seqno.to_be_bytes());
    p
}

#[test]
fn verification_lapses_after_enough_unechoed_emissions() {
    let (mut a, _) = heard_once();
    emit(&mut a, 100, 0);
    rx(&mut a, 110, mac(2), &echo_of(mac(1), 1));
    let now = Duration::from_millis(120);
    assert_eq!(a.next_hop(now, mac(2)), Some(mac(2)));
    for _ in 1..MAX_MISSED_ECHOES {
        emit(&mut a, 120, 0);
    }
    assert_eq!(a.next_hop(now, mac(2)), Some(mac(2)));
    emit(&mut a, 120, 0);
    assert_eq!(a.next_hop(now, mac(2)), None);
    assert_eq!(a.originator_table[&mac(2)].best_next_hop, None);
}

#[test]
fn an_echo_verifies_only_the_interface_that_sent_the_seqno() {
    let (mut a, _) = heard_once();
    emit(&mut a, 100, 0);
    emit(&mut a, 100, 1);
    rx(&mut a, 110, mac(2), &echo_of(mac(1), 1));
    assert!(a.verified_on(mac(2), 0));
    assert!(!a.verified_on(mac(2), 1));
}

#[test]
fn a_suppressed_emission_pushes_nothing() {
    let (mut a, _) = heard_once();
    emit(&mut a, 100, 0);
    // Interface 1 has `tx_ogm` off: its timer advances, nothing is produced.
    a.on_interface_emitted(1, Duration::from_millis(100));
    rx(&mut a, 110, mac(2), &echo_of(mac(1), 1));
    assert!(!a.verified_on(mac(2), 1));
}

#[test]
fn an_exempt_mark_verifies_until_the_gate_is_turned_back_on() {
    let mut a = Engine::new(mac(1));
    let mut b = Engine::new(mac(2));
    let ogm = emit(&mut b, 0, 0);
    a.note_exempt(mac(2), 1);
    rx(&mut a, 10, mac(2), &ogm);
    let now = Duration::from_millis(20);
    assert_eq!(a.next_hop(now, mac(2)), Some(mac(2)));
    a.clear_exempt(1);
    assert_eq!(a.next_hop(now, mac(2)), None);
}

#[test]
fn evicting_and_relearning_an_originator_keeps_its_neighbour_verified() {
    let (mut a, mut b) = heard_once();
    emit(&mut a, 100, 0);
    rx(&mut a, 110, mac(2), &echo_of(mac(1), 1));
    a.originator_table.clear();
    let ogm = emit(&mut b, 200, 0);
    rx(&mut a, 210, mac(2), &ogm);
    let now = Duration::from_millis(220);
    assert_eq!(a.next_hop(now, mac(2)), Some(mac(2)));
}

#[test]
fn a_full_evidence_table_replaces_only_a_lapsed_entry() {
    let mut a = BatmanEngine::<2, 1>::new(mac(1));
    let now = Duration::ZERO;
    let mut tx = [0u8; 256];
    let mut send = |a: &mut BatmanEngine<2, 1>| {
        a.produce_periodic_broadcast(now, &mut tx).unwrap();
        a.on_interface_emitted(0, now);
    };
    send(&mut a);
    a.note_echo(now, mac(2), 1);
    a.note_echo(now, mac(3), 1);
    a.note_echo(now, mac(4), 1);
    assert!(a.verified_on(mac(2), 0) && a.verified_on(mac(3), 0));
    assert!(!a.verified_on(mac(4), 0), "no live entry is displaced");
    for _ in 0..MAX_MISSED_ECHOES {
        send(&mut a);
    }
    let latest = a.sequence_number;
    a.note_echo(now, mac(4), latest);
    assert!(a.verified_on(mac(4), 0));
}

#[test]
fn an_authenticated_engine_neither_echoes_nor_listens() {
    let mut a = Engine::new(mac(1));
    a.set_require_proof(true);
    let mut b = Engine::new(mac(2));
    let ogm = emit(&mut b, 0, 0);
    let reply = rx(&mut a, 10, mac(2), &ogm);
    assert_ne!(reply.first(), Some(&ECHO));
    emit(&mut a, 100, 0);
    rx(&mut a, 110, mac(2), &echo_of(mac(1), 1));
    assert!(!a.verified_on(mac(2), 0));
}

/// A copy of `ogm` as a neighbour would relay it: one hop spent.
fn relayed(ogm: &[u8]) -> Vec<u8> {
    let mut copy = ogm.to_vec();
    copy[2] -= 1;
    copy
}

#[test]
fn a_direct_copy_behind_a_relayed_one_is_echoed() {
    let (mut a, mut b) = heard_once();
    let ogm = emit(&mut b, 100, 0);
    // The relayed copy arrives first and takes the one re-flood or echo.
    rx(&mut a, 110, mac(3), &relayed(&ogm));
    assert_eq!(rx(&mut a, 120, mac(2), &ogm).first(), Some(&ECHO));
}

#[test]
fn a_stale_direct_ogm_is_still_echoed() {
    let (mut a, mut b) = heard_once();
    let older = emit(&mut b, 100, 0);
    let newer = emit(&mut b, 200, 0);
    rx(&mut a, 210, mac(2), &newer);
    assert_eq!(rx(&mut a, 220, mac(2), &older).first(), Some(&ECHO));
}

#[test]
fn a_relayed_ogm_is_never_echoed() {
    let mut a = Engine::new(mac(1));
    let mut b = Engine::new(mac(2));
    let ogm = emit(&mut b, 0, 0);
    assert!(rx(&mut a, 10, mac(3), &relayed(&ogm)).is_empty());
}

#[test]
fn a_neighbour_reflooding_our_ogm_is_verified_by_it() {
    let (mut a, mut b) = heard_once();
    let ogm = emit(&mut a, 100, 0);
    rx(&mut b, 110, mac(1), &ogm);
    assert!(!a.verified_on(mac(2), 0));
    assert_eq!(a.unverified_neighbors(), 1);
    rx(&mut a, 120, mac(2), &relayed(&ogm));
    assert!(a.verified_on(mac(2), 0));
    assert_eq!(a.unverified_neighbors(), 0);
}

#[test]
fn a_direct_ogm_whose_reflood_does_not_fit_is_echoed_instead() {
    let (mut a, mut b) = heard_once();
    emit(&mut a, 100, 0);
    rx(&mut a, 110, mac(2), &echo_of(mac(1), 1));
    let ogm = emit(&mut b, 200, 0);
    let data = frame(mac(2), &ogm);
    let parsed = LinkFrame::ref_from_prefix(&data).unwrap().0;
    // Exactly the OGM as received, so the stamp a re-flood adds does not fit.
    let mut tx = vec![0u8; ogm.len()];
    let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
    engine_rx(&mut a, 210, parsed, &mut reply);
    assert_eq!(a.relay_oversize_drops(), 1);
    assert_eq!(reply.protocol, ETH_P_BATMAN);
    assert_eq!(reply.dst, Mac::BROADCAST);
    assert_eq!(reply.payload[..12], echo_of(mac(2), 2));
}

/// `a` on a 1 s to 16 s OGM schedule, its interval wound out to 16 s, still
/// routing to `b` (MAC 2) on `b`'s echo of `a`'s first OGM. One more emission
/// pushes that number out of the window.
///
/// `relay` is a second neighbour holding a path to `b`, and the number of
/// `a`'s OGM it echoes.
fn about_to_lapse(relay: Option<(Mac, u32)>) -> Engine {
    let mut a = Engine::new(mac(1));
    a.configure_interface_ogm(
        0,
        Duration::from_secs(1),
        Duration::from_secs(16),
        Duration::ZERO,
    );
    let mut b = Engine::new(mac(2));
    let ogm = emit(&mut b, 0, 0);
    if let Some((via, _)) = relay {
        // Poor enough that `b`'s own path is preferred until it lapses,
        // although `via` has echoed more recently (design 41).
        let mut poor = ogm.clone();
        poor[OGM_TQ] = 60;
        rx(&mut a, 5, via, &poor);
    }
    rx(&mut a, 10, mac(2), &ogm);
    for seqno in 1..=MAX_MISSED_ECHOES as u32 {
        let at = 100 + u64::from(seqno);
        emit(&mut a, at, 0);
        if seqno == 1 {
            rx(&mut a, at, mac(2), &echo_of(mac(1), seqno));
        }
        if let Some((via, echoed)) = relay
            && echoed == seqno
        {
            rx(&mut a, at, via, &echo_of(mac(1), seqno));
        }
    }
    assert_eq!(selected(&a), Some(mac(2)));
    assert_eq!(interval(&a), Duration::from_secs(16));
    a
}

/// The next hop `a` forwards to `b` on.
fn selected(a: &Engine) -> Option<Mac> {
    a.next_hop(Duration::from_millis(200), mac(2))
}

fn interval(a: &Engine) -> Duration {
    a.ogm_schedule().next().unwrap().current_interval
}

/// The rule: a route taken away because its evidence lapsed is a lost route,
/// as design 33 counts one, so it resets Trickle although the path is still
/// held. The emission that lapses it is the only place to see this, since a
/// later purge finds no next hop to lose.
#[test]
fn a_route_lost_to_lapsed_evidence_resets_trickle() {
    let mut a = about_to_lapse(None);
    emit(&mut a, 200, 0);
    assert_eq!(selected(&a), None);
    assert_eq!(interval(&a), Duration::from_secs(1));
}

/// With a verified survivor the route is kept, only its next hop changes, and
/// that is not a reason to reset (design 33).
#[test]
fn lapsed_evidence_with_a_verified_survivor_does_not_reset_trickle() {
    let mut a = about_to_lapse(Some((mac(3), 8)));
    emit(&mut a, 200, 0);
    assert_eq!(selected(&a), Some(mac(3)));
    assert_eq!(interval(&a), Duration::from_secs(16));
}
