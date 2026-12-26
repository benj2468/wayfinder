//! Design 36's per-neighbour delivery ledger: the counts a next-hop proof
//! will be judged against.
//!
//! The next-hop proof shows that a neighbour's key is reachable now. It says
//! nothing about whether the data sent to that neighbour arrives, and a keyless
//! relay that carries control traffic but swallows data (#121) lives in that
//! gap. Design 36 closes it by having each proof response report how many of
//! the challenger's directed frames the responder accepted. This module keeps
//! the two numbers that comparison needs, per neighbour:
//!
//! - **`sent`**: pairwise-tagged directed frames this node *committed* to the
//!   neighbour, meaning `plan_dispatch` put them on at least one interface. It
//!   is bumped through [`note_directed_sent`](OgmAuth::note_directed_sent),
//!   not in [`tag_directed`](OgmAuth::tag_directed), because a frame is
//!   tagged before the transmit gate and the route check, and a frame dropped
//!   here must not read as one lost on the way (design 36 §4.2).
//! - **`accepted`**: directed frames from the neighbour that
//!   [`verify_directed`](OgmAuth::verify_directed) accepted. Only that
//!   function's `Accepted` arm counts, so a forged, replayed or too-late frame
//!   never moves it. The proof response (verified nonce-fresh) and fan-out
//!   multicast (one transmission, several audiences) are left out on both
//!   sides, so both ends count the same set of frames.
//!
//! A row belongs to an *identity*, not only an address. A re-cache of the same
//! identity (a renewal, a re-flooded OGM, an agreement-key rotation) never
//! touches it, so re-caching cannot be used to reset the counts. A different
//! identity at the same address starts a fresh row.
//!
//! Not to be confused with [`crate::delivery`], design 46's end-to-end ledgers
//! keyed by `(destination, first hop)` for the insider case; this one is
//! per-neighbour, for the outsider wormhole (design 46 §6).
//!
//! The proof response reports `accepted` ([`answer_challenge`]), with the row's
//! random **epoch**, so a challenger can tell a count that began again from
//! frames that were lost. Nothing judges the report yet: that check is design
//! 36 §4.4-§4.6.
//!
//! [`answer_challenge`]: OgmAuth::answer_challenge

use super::*;

/// How much of an identity key a [`DeliveryRow`] keeps.
const IDENTITY_LEN: usize = 8;

/// One neighbour's delivery counts. See the module doc.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeliveryRow {
    /// The neighbour's address, the row's key.
    mac: Mac,
    /// The identity the counts belong to: the start of its Ed25519 key. A
    /// different key at `mac` is a new peer as far as the counts go, and
    /// replaces the row.
    ///
    /// Eight bytes, not the key: this only notices a change, it proves nothing.
    /// To slip past it a second certified key would have to match these 64 bits
    /// and hash to the same address, and it would gain only the old counts. The
    /// 24 bytes saved per row are stack on the WL55.
    identity: [u8; IDENTITY_LEN],
    /// Names this run of the counts, reported beside `accepted`. Drawn afresh
    /// for every row made, so a count that began again is never read as frames
    /// lost (design 36 §4.3).
    pub(super) epoch: u32,
    /// Directed frames committed to this neighbour. Wrapping: the check reads
    /// differences, which stay correct across a wrap (design 36 §5.1).
    sent: u32,
    /// Directed frames accepted from this neighbour. Wrapping, as `sent`.
    pub(super) accepted: u32,
    /// The monotonic second this row was last touched, for least-recently-used
    /// eviction when the ledger is full. Whole seconds in a `u32`, not a
    /// `Duration`: the ledger is part of the router, whose size counts against
    /// the WL55 stack budget.
    last_used: u32,
}

/// A neighbour's delivery counts, as [`OgmAuth::delivery_counts`] reports
/// them.
///
/// Both counts wrap at `u32::MAX`. They mean something only as differences
/// between two readings, which is how design 36's check uses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryCounts {
    /// Pairwise-tagged directed frames this node committed to the neighbour:
    /// put on at least one interface, not merely tagged.
    pub sent: u32,
    /// Pairwise-tagged directed frames from the neighbour that passed the tag
    /// and replay checks.
    pub accepted: u32,
}

impl<
    const MAX_NEIGHBOR_KEYS: usize,
    const MAX_REVOKED: usize,
    const MAX_IN_FLIGHT_CERT_REQUESTS: usize,
    const MAX_PENDING_REPLIES: usize,
> OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS, MAX_PENDING_REPLIES>
{
    /// Count one pairwise-tagged directed frame as committed to next hop `dst`.
    ///
    /// The dispatcher calls this once a tagged frame has at least one
    /// interface to go out on, and not before. A frame the link then loses
    /// (a full radio queue, a send error) still counts, since that is real
    /// loss toward the neighbour. A `dst` with no live key is ignored: no frame
    /// could have been tagged for it.
    pub fn note_directed_sent(&mut self, dst: Mac) {
        if let Some(row) = self.live_row(dst) {
            row.sent = row.sent.wrapping_add(1);
        }
    }

    /// Count one directed frame from `src`, under identity `ed_pubkey`, as
    /// accepted. Called only from [`verify_directed`](Self::verify_directed)'s
    /// `Accepted` arm, which passes the identity of the live key that checked
    /// the tag. Taking it from there rather than looking `src` up again keeps
    /// the receive path at one search of the key table (design 36 §4.7).
    pub(super) fn note_directed_accepted(&mut self, src: Mac, ed_pubkey: [u8; 32]) {
        if let Some(row) = self.ledger_row(src, ed_pubkey) {
            row.accepted = row.accepted.wrapping_add(1);
        }
    }

    /// The delivery counts this node holds for neighbour `mac`, or `None` if
    /// it has no row for it yet.
    pub fn delivery_counts(&self, mac: Mac) -> Option<DeliveryCounts> {
        self.delivery
            .iter()
            .find(|r| r.mac == mac)
            .map(|r| DeliveryCounts {
                sent: r.sent,
                accepted: r.accepted,
            })
    }

    /// The ledger row for `mac` under the identity its live cached key
    /// carries, or `None` when no live key is cached for it.
    pub(super) fn live_row(&mut self, mac: Mac) -> Option<&mut DeliveryRow> {
        let ed_pubkey = self.live_neighbor(mac)?.cert.ed_pubkey;
        self.ledger_row(mac, ed_pubkey)
    }

    /// The ledger row for `mac` under identity `ed_pubkey`, created if there is
    /// none, and replaced if the row there belongs to another identity. With
    /// the ledger full, a new row takes the least-recently-used slot.
    ///
    /// `None` only for a ledger of capacity zero, without a nonce session, or
    /// once the nonce counter a new row's epoch draws from is exhausted. Design
    /// 36 §4.1 will also refuse a row when every slot holds a struck or
    /// quarantined neighbour.
    fn ledger_row(&mut self, mac: Mac, ed_pubkey: [u8; 32]) -> Option<&mut DeliveryRow> {
        let identity = *ed_pubkey.first_chunk::<IDENTITY_LEN>()?;
        let idx = match self.delivery.iter().position(|r| r.mac == mac) {
            Some(i) if self.delivery[i].identity == identity => i,
            Some(i) => {
                self.delivery[i] = self.fresh_row(mac, identity)?;
                i
            }
            None => {
                let fresh = self.fresh_row(mac, identity)?;
                match self.delivery.push(fresh) {
                    Ok(()) => self.delivery.len() - 1,
                    Err(fresh) => {
                        let (i, _) = self
                            .delivery
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, r)| r.last_used)?;
                        self.delivery[i] = fresh;
                        i
                    }
                }
            }
        };
        let row = &mut self.delivery[idx];
        row.last_used = self.now.as_secs() as u32;
        Some(row)
    }

    /// An empty row for `mac` under `identity`, with a new epoch.
    ///
    /// The epoch is a nonce draw under its own domain, so it differs between
    /// rows of one session and between boots. `None` without a session, which
    /// could only repeat one (design 51 §6).
    fn fresh_row(&mut self, mac: Mac, identity: [u8; IDENTITY_LEN]) -> Option<DeliveryRow> {
        let (key, seq) = self.next_nonce_input()?;
        let [e0, e1, e2, e3, ..] = frame_tag(&key, seq, DELIVERY_EPOCH_DOMAIN, &mac.0);
        Some(DeliveryRow {
            mac,
            identity,
            epoch: u32::from_le_bytes([e0, e1, e2, e3]),
            sent: 0,
            accepted: 0,
            last_used: self.now.as_secs() as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use batman::wire::BATMAN_VERSION;
    use wayfinder_auth::Authority;

    /// `a` (`mac(2)`) and `b` (`mac(3)`), holding each other's keys.
    fn peered() -> (OgmAuth, OgmAuth) {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        mutual_verify(&mut a, mac(2), &mut b, mac(3));
        (a, b)
    }

    /// A unicast-shaped body: a pairwise-tagged sub-type.
    const UNICAST: [u8; 4] = [0x00, BATMAN_VERSION, 0xAB, 0xCD];

    /// `a` tags `frame` to `mac(3)`, returning the trailer.
    fn tag(a: &mut OgmAuth, frame: &[u8]) -> [u8; DIRECTED_TRAILER_LEN] {
        let mut trailer = [0u8; DIRECTED_TRAILER_LEN];
        a.tag_directed(mac(3), frame, &mut trailer).expect("tag");
        trailer
    }

    fn counts(sent: u32, accepted: u32) -> Option<DeliveryCounts> {
        Some(DeliveryCounts { sent, accepted })
    }

    /// Each committed frame counts once toward its next hop.
    #[test]
    fn a_committed_frame_counts_as_sent() {
        let (mut a, _) = peered();
        for _ in 0..3 {
            a.note_directed_sent(mac(3));
        }
        assert_eq!(a.delivery_counts(mac(3)), counts(3, 0));
    }

    /// Tagging is not committing: a frame tagged and then dropped on the
    /// transmit gate or for want of a route was never sent toward anyone.
    #[test]
    fn tagging_alone_does_not_count_as_sent() {
        let (mut a, _) = peered();
        tag(&mut a, &UNICAST);
        assert_eq!(a.delivery_counts(mac(3)).map_or(0, |c| c.sent), 0);
    }

    /// No row for a next hop this node holds no key for: it could not have
    /// tagged a frame to it, and an attacker-chosen address must not take a
    /// ledger slot.
    #[test]
    fn a_neighbour_without_a_key_gets_no_row() {
        let (mut a, _) = peered();
        a.note_directed_sent(mac(9));
        assert_eq!(a.delivery_counts(mac(9)), None);
    }

    /// A directed frame that verifies counts once as accepted.
    #[test]
    fn an_accepted_directed_frame_counts_as_accepted() {
        let (mut a, mut b) = peered();
        let trailer = tag(&mut a, &UNICAST);
        assert!(b.verify_directed(mac(2), &UNICAST, &trailer));
        assert_eq!(b.delivery_counts(mac(2)), counts(0, 1));
    }

    /// A replayed frame, and a frame whose body was altered, are refused and
    /// do not move the count: a relay cannot inflate what it delivered by
    /// repeating or forging frames.
    #[test]
    fn a_replayed_or_tampered_frame_is_not_counted() {
        let (mut a, mut b) = peered();
        let trailer = tag(&mut a, &UNICAST);
        assert!(b.verify_directed(mac(2), &UNICAST, &trailer));
        assert!(!b.verify_directed(mac(2), &UNICAST, &trailer), "replay");

        let trailer = tag(&mut a, &UNICAST);
        let mut tampered = UNICAST;
        tampered[3] ^= 1;
        assert!(!b.verify_directed(mac(2), &tampered, &trailer), "tampered");

        assert_eq!(b.delivery_counts(mac(2)), counts(0, 1));
    }

    /// The proof response is left out on both sides (design 36 §4.2), so a
    /// late response is never counted as delivered data.
    #[test]
    fn a_proof_response_is_not_counted_as_accepted() {
        let (mut a, mut b) = peered();
        let mut response = [0u8; 2 + CHALLENGE_RESPONSE_LEN];
        response[0] = BatmanPacketType::NextHopResponse.as_u8();
        response[1] = BATMAN_VERSION;
        let trailer = tag(&mut a, &response);
        assert!(b.verify_directed_nonce_fresh(mac(2), &response, &trailer));
        assert_eq!(b.delivery_counts(mac(2)).map_or(0, |c| c.accepted), 0);
    }

    /// Fan-out multicast has several audiences per transmission, so it has no
    /// single `sent` to match and is left out of `accepted` too.
    #[test]
    fn a_fanout_frame_is_not_counted_as_accepted() {
        let (mut a, mut b) = peered();
        let mut trailer = [0u8; FANOUT_TRAILER_LEN];
        a.sign_fanout(b"group", &mut trailer).expect("sign");
        assert!(b.verify_fanout(mac(2), b"group", &trailer));
        assert_eq!(b.delivery_counts(mac(2)).map_or(0, |c| c.accepted), 0);
    }

    /// **Re-caching the same identity keeps the counts** (design 36 §5.4,
    /// test 8). `verify_ogm` re-caches a neighbour on every verified OGM, so
    /// if that reset the ledger, a relay repeating the neighbour's genuine
    /// OGMs could wipe the evidence before every proof.
    #[test]
    fn re_caching_the_same_identity_keeps_the_counts() {
        let (mut a, mut b) = peered();
        for _ in 0..5 {
            a.note_directed_sent(mac(3));
        }
        let trailer = tag(&mut a, &UNICAST);
        assert!(b.verify_directed(mac(2), &UNICAST, &trailer));

        // A fresh verified OGM from each side re-caches the other.
        mutual_verify(&mut a, mac(2), &mut b, mac(3));

        assert_eq!(a.delivery_counts(mac(3)), counts(5, 0));
        assert_eq!(b.delivery_counts(mac(2)), counts(0, 1));
    }

    /// A different identity at the same address is a different peer, so its
    /// counts start from zero rather than inheriting the old holder's.
    #[test]
    fn a_new_identity_at_the_same_address_starts_a_fresh_row() {
        let (mut a, _) = peered();
        for _ in 0..5 {
            a.note_directed_sent(mac(3));
        }
        // The same state the release points (expiry, revocation, reboot)
        // leave once another key is admitted at the address.
        let slot = a
            .neighbors
            .iter_mut()
            .find(|n| n.cert.mac == mac(3))
            .expect("mac(3) is cached");
        slot.cert.ed_pubkey = [0x77; 32];

        a.note_directed_sent(mac(3));
        assert_eq!(a.delivery_counts(mac(3)), counts(1, 0));
    }

    /// The ledger is bounded: a full ledger gives the least-recently-used row
    /// to the newcomer and keeps the rest.
    #[test]
    fn a_full_ledger_evicts_the_least_recently_used_row() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a: OgmAuth<2, 4, 2, 2> = {
            let kp = Keypair::from_seed(&[2; 32]);
            let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
            OgmAuth::with_capacities(kp, cert, authority.trust_anchor())
        };
        a.seed_session(wayfinder_auth::SessionEntropy::from_random_bytes([2; 32]));
        let at = |a: &mut OgmAuth<2, 4, 2, 2>, s: u64| {
            a.set_time(Duration::from_secs(s), Clocked::At(s))
        };

        at(&mut a, 100);
        a.ledger_row(mac(10), [10; 32]).expect("room").sent = 1;
        at(&mut a, 101);
        a.ledger_row(mac(11), [11; 32]).expect("room").sent = 2;
        // mac(10) is used again, so mac(11) is now the oldest.
        at(&mut a, 102);
        a.ledger_row(mac(10), [10; 32]).expect("existing row");
        at(&mut a, 103);
        a.ledger_row(mac(12), [12; 32]).expect("evicts the oldest");

        assert_eq!(a.delivery_counts(mac(10)), counts(1, 0));
        assert_eq!(a.delivery_counts(mac(11)), None, "least recently used");
        assert_eq!(a.delivery_counts(mac(12)), counts(0, 0));
    }
}
