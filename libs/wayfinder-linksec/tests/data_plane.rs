//! Design 27 §11's data-plane tests, as design 70 §3.3 changes them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use interfaces::frame::Mac;
use wayfinder_linksec::Mode;
use wayfinder_linksec::OVERHEAD;
use wayfinder_linksec::Refusal;
use wayfinder_linksec::SealError;

#[test]
fn seal_then_receive_round_trips() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    let f = a.broadcast(b"user data");
    assert_eq!(f.body.len(), 9 + OVERHEAD);
    assert!(!f.body.windows(9).any(|w| w == b"user data"));
    assert_eq!(b.hear(&f, 1).0, Ok(Some((0x88B5, b"user data".to_vec()))));
}

#[test]
fn flipping_any_byte_is_refused_and_moves_nothing() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    a.broadcast(b"1");
    a.broadcast(b"2");
    let f = a.broadcast(b"user data");
    // The TCI's own bits have their own refusals below; PN, ciphertext and ICV
    // must all fail authentication or name a key we do not hold.
    for i in 1..f.body.len() {
        let mut bad = f.clone();
        bad.body[i] ^= 0x01;
        let got = b.hear(&bad, 1).0;
        let want = if (1..5).contains(&i) {
            Refusal::NoSa
        } else {
            Refusal::NotValid
        };
        assert_eq!(got, Err(want), "body byte {i}");
    }
    let mut dst = f.clone();
    dst.dst.0[5] ^= 1;
    assert_eq!(b.hear(&dst, 1).0, Err(Refusal::NotValid));
    let mut src = f.clone();
    src.src.0[5] ^= 1;
    assert_eq!(b.hear(&src, 1).0, Err(Refusal::NoSa));
    assert!(b.hear(&f, 1).0.is_ok(), "the true frame still opens");
}

#[test]
fn malformed_and_downgraded_frames_are_refused() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    let f = a.broadcast(b"x");
    let with_tci = |tci: u8| {
        let mut g = f.clone();
        g.body[0] = tci;
        g
    };
    let tci = f.body[0];
    for version in 1..4u8 {
        let got = b.hear(&with_tci(tci | version << 6), 1).0;
        assert_eq!(got, Err(Refusal::BadTag), "version {version}");
    }
    assert_eq!(b.hear(&with_tci(tci | 1), 1).0, Err(Refusal::BadTag));
    assert_eq!(b.hear(&with_tci(tci & !0x20), 1).0, Err(Refusal::Downgrade));
    for len in 0..OVERHEAD {
        let mut short = f.clone();
        short.body.truncate(len);
        assert_eq!(b.hear(&short, 1).0, Err(Refusal::BadTag), "len {len}");
    }
    assert_eq!(b.hear_on(1, &f, 1).0, Err(Refusal::BadTag), "not secured");
}

#[test]
fn replay_is_late_and_reordering_is_accepted_once() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    let frames: Vec<Frame> = (0..100).map(|i| a.broadcast(&[i])).collect();
    assert!(b.hear(&frames[1], 1).0.is_ok());
    assert!(b.hear(&frames[0], 1).0.is_ok(), "reordered");
    assert_eq!(b.hear(&frames[0], 1).0, Err(Refusal::Late));
    assert_eq!(b.hear(&frames[1], 1).0, Err(Refusal::Late));
    assert!(b.hear(&frames[99], 1).0.is_ok());
    assert_eq!(b.hear(&frames[35], 1).0, Err(Refusal::Late), "below window");
    assert!(b.hear(&frames[36], 1).0.is_ok(), "oldest in the window");
}

#[test]
fn a_forged_huge_counter_does_not_move_the_window() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    let f = a.broadcast(b"x");
    let mut forged = f.clone();
    forged.body[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(b.hear(&forged, 1).0, Err(Refusal::NotValid));
    assert!(b.hear(&f, 1).0.is_ok());
    assert_eq!(b.sec.keys_held(), 1);
}

#[test]
fn the_window_starts_at_the_exchange_counter_floor() {
    let (mut a, mut b) = pair();
    let old: Vec<Frame> = (0..3).map(|i| a.broadcast(&[i])).collect();
    exchange(&mut a, &mut b, 0);
    for f in &old {
        assert_eq!(b.hear(f, 1).0, Err(Refusal::Late));
    }
    let new = a.broadcast(b"new");
    assert!(b.hear(&new, 1).0.is_ok());
}

#[test]
fn a_rebooted_receiver_never_delivers_a_recorded_stream() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    let recorded: Vec<Frame> = (0..5).map(|i| a.broadcast(&[i])).collect();
    for f in &recorded {
        assert!(b.hear(f, 1).0.is_ok());
    }
    let mut b = node_of(&authority(), 3, 2, RADIO);
    b.learn(&a);
    for f in &recorded {
        assert_eq!(b.hear(f, 2).0, Err(Refusal::NoSa));
    }
    exchange(&mut a, &mut b, 400_000);
    for f in &recorded {
        assert_eq!(b.hear(f, 400_001).0, Err(Refusal::Late));
    }
}

#[test]
fn a_rebooted_sender_never_repeats_a_key_and_nonce() {
    let mut a = node_of(&authority(), 2, 1, RADIO);
    let first = a.broadcast(b"same payload");
    let key_id = a.sec.key_id(0).unwrap();
    let mut a = node_of(&authority(), 2, 2, RADIO);
    let second = a.broadcast(b"same payload");
    assert_ne!(a.sec.key_id(0).unwrap(), key_id);
    assert_ne!(first.body, second.body);
}

#[test]
fn a_key_accepted_on_one_interface_is_unknown_on_another() {
    let (mut a, mut b) = pair();
    b.sec.enable(1, RADIO);
    exchange(&mut a, &mut b, 0);
    let f = a.broadcast(b"x");
    assert_eq!(b.hear_on(1, &f, 1).0, Err(Refusal::NoSa));
    assert!(b.hear(&f, 1).0.is_ok());
}

#[test]
fn two_ports_of_one_sender_interleave_without_late() {
    let (mut a, mut b) = pair();
    a.sec.enable(1, RADIO);
    // `b` is on both of `a`'s interfaces.
    a.learn_on(1, &b);
    exchange(&mut a, &mut b, 0);
    // The second port's first frame pulls its key.
    let f = a.send(1, Mac::BROADCAST, b"port 1");
    let (got, reqs) = b.hear(&f, 400_000);
    assert_eq!(got, Err(Refusal::NoSa));
    let (_, resps) = a.hear_on(1, &reqs[0], 400_000);
    assert_eq!(b.hear(&resps[0], 400_000).0, Ok(None));
    for i in 0..4 {
        let p0 = a.broadcast(&[i]);
        let p1 = a.send(1, Mac::BROADCAST, &[i]);
        assert!(b.hear(&p0, 400_001).0.is_ok());
        assert!(b.hear(&p1, 400_001).0.is_ok());
    }
}

#[test]
fn our_own_frame_back_is_silent_and_transmit_continues() {
    let mut a = node(2);
    let f = a.broadcast(b"x");
    assert_eq!(a.hear(&f, 0).0, Err(Refusal::SelfEcho));
    let next = a.broadcast(b"y");
    assert!(a.hear(&next, 0).1.is_empty());
}

#[test]
fn a_frame_under_our_key_that_we_never_sent_is_a_clone() {
    // The same seed and boot: one process forked.
    let mut a = node(2);
    let mut fork = node(2);
    a.broadcast(b"1");
    fork.broadcast(b"1");
    let ahead = fork.broadcast(b"2");
    assert_eq!(a.hear(&ahead, 0).0, Err(Refusal::Clone));
    let mut forged = ahead.clone();
    let last = forged.body.len() - 1;
    forged.body[last] ^= 1;
    assert_eq!(a.hear(&forged, 0).0, Err(Refusal::NotValid));
    a.broadcast(b"still sending");
}

#[test]
fn check_mode_stops_admitting_plain_once_a_sender_has_sealed() {
    let (mut a, mut b) = pair();
    assert_eq!(
        b.sec.accept_plain(Mode::Strict, a.mac),
        Err(Refusal::Untagged)
    );
    assert_eq!(b.sec.accept_plain(Mode::Check, a.mac), Ok(()));
    exchange(&mut a, &mut b, 0);
    assert_eq!(b.sec.accept_plain(Mode::Check, a.mac), Ok(()));
    let f = a.broadcast(b"x");
    assert!(b.hear(&f, 1).0.is_ok());
    assert_eq!(
        b.sec.accept_plain(Mode::Check, a.mac),
        Err(Refusal::Untagged)
    );
}

#[test]
fn empty_and_largest_payloads_and_one_byte_over() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    assert_eq!(b.hear(&a.broadcast(b""), 1).0, Ok(Some((0x88B5, vec![]))));
    // The receive scratch is 512 B and holds inner protocol plus payload.
    let big = [7u8; 510];
    assert_eq!(
        b.hear(&a.broadcast(&big), 1).0,
        Ok(Some((0x88B5, big.to_vec())))
    );
    assert_eq!(
        b.hear(&a.broadcast(&[7u8; 511]), 1).0,
        Err(Refusal::TooLong)
    );
    let mut out = [0u8; 10 + OVERHEAD];
    let seal = |a: &mut Node, p: &[u8], out: &mut [u8]| a.sec.seal(0, Mac::BROADCAST, 1, p, out);
    assert_eq!(seal(&mut a, &[0; 10], &mut out), Ok(out.len()));
    assert_eq!(seal(&mut a, &[0; 11], &mut out), Err(SealError::TooLong));
    assert_eq!(
        a.sec.seal(3, Mac::BROADCAST, 1, b"", &mut out),
        Err(SealError::NoKey)
    );
}
