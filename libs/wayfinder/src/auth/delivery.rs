//! Design 36's per-neighbour delivery ledger, and the check that judges a
//! next-hop proof against it.
//!
//! The next-hop proof shows that a neighbour's key is reachable now. It says
//! nothing about whether the data sent to that neighbour arrives, and a keyless
//! relay that carries control traffic but swallows data (#121) lives in that
//! gap. Design 36 closes it by having each proof response report how many of
//! the challenger's directed frames the responder accepted. This module keeps
//! the two numbers that comparison needs, per neighbour:
//!
//! Only frames carrying data count, by one rule on both sides
//! ([`carries_data`]): what a relay lets through to look healthy must not make
//! up for the data it swallows.
//!
//! - **`sent`**: pairwise-tagged data frames this node *committed* to the
//!   neighbour, meaning `plan_dispatch` put them on at least one interface. It
//!   is bumped through [`note_directed_sent`](OgmAuth::note_directed_sent),
//!   not in [`tag_directed`](OgmAuth::tag_directed), because a frame is
//!   tagged before the transmit gate and the route check, and a frame dropped
//!   here must not read as one lost on the way (design 36 §4.2).
//! - **`accepted`**: data frames from the neighbour that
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
//! frames that were lost. [`judge_delivery`](OgmAuth::judge_delivery) compares
//! the report with `sent`. A neighbour that received too little earns no proof
//! and is refused for a while, longer each time, unless it is the only way
//! this node hears.
//!
//! [`answer_challenge`]: OgmAuth::answer_challenge

use super::*;

/// How much of an identity key a [`DeliveryRow`] keeps.
const IDENTITY_LEN: usize = 8;

/// Fewest data frames a round is judged on. With fewer, chance losses decide.
const MIN_SAMPLE: u32 = 16;

/// A neighbour must have accepted at least one in this many of the data frames
/// sent to it. Set to catch a relay that swallows data, not to grade a link.
const DELIVERY_FLOOR_DEN: u64 = 4;

/// Most strikes a neighbour holds. The refusal doubles with each.
const MAX_STRIKES: u8 = 6;

/// Judged passes in a row that take one strike off. One is not enough: a clean
/// round after a failure is just what a relay that alternates would show.
const FORGIVE_AFTER: u8 = 8;

/// How many proof intervals the first refusal lasts.
const QUARANTINE_INTERVALS: u32 = 10;

/// Whether `frame` carries application data, the only traffic the ledger
/// counts.
///
/// A relay that swallows data can tell it from control traffic by the clear
/// sub-type byte, and carries the rest. Counting challenges or pings would let
/// those hide the loss: at three data frames a round, the one challenge alone
/// would keep the ratio at a quarter.
fn carries_data(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied().and_then(BatmanPacketType::from_u8),
        Some(
            BatmanPacketType::Unicast
                | BatmanPacketType::UnicastTracked
                | BatmanPacketType::UnicastTrackedOpen
                | BatmanPacketType::Mcast
        )
    )
}

/// What a proof response says about the data its sender accepted from us.
#[derive(Debug, Clone, Copy)]
pub(super) struct DeliveryReport {
    /// Names the run of the count; a new one means it started over.
    epoch: u32,
    /// Data frames accepted from us in that run. Wrapping.
    accepted: u32,
}

impl DeliveryReport {
    /// Read a report as [`OgmAuth::answer_challenge`] wrote it.
    pub(super) fn from_bytes(bytes: &[u8; DELIVERY_REPORT_LEN]) -> Self {
        let [e0, e1, e2, e3, a0, a1, a2, a3] = *bytes;
        Self {
            epoch: u32::from_le_bytes([e0, e1, e2, e3]),
            accepted: u32::from_le_bytes([a0, a1, a2, a3]),
        }
    }
}

/// Where the counts stood at the last judged or anchoring proof. The next
/// judgement is on what happened since.
#[derive(Debug, Clone, Copy)]
struct Baseline {
    sent: u32,
    report: DeliveryReport,
}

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
    /// `sent` when this node last challenged the neighbour: what the answer to
    /// that challenge is judged on. Here and not beside the nonce, so that a
    /// row made afresh in between starts all its counts together.
    asked: u32,
    /// `None` until the neighbour first answers.
    baseline: Option<Baseline>,
    /// Judged failures not yet forgiven, up to [`MAX_STRIKES`].
    strikes: u8,
    /// Judged passes since the last failure or forgiven strike.
    clean_rounds: u8,
    /// The monotonic second the refusal for the last failure counts from. Means
    /// nothing without strikes.
    struck_at: u32,
    /// The monotonic second of the neighbour's last genuine answer, credited or
    /// not.
    answered_at: u32,
}

impl DeliveryRow {
    /// Whether the neighbour is still refused for its last failure, at `now`
    /// seconds, where the first refusal lasts `base` seconds.
    fn quarantined(&self, now: u32, base: u32) -> bool {
        self.strikes > 0
            && now.saturating_sub(self.struck_at)
                < base.saturating_mul(1 << (self.strikes.min(MAX_STRIKES) - 1))
    }

    /// Drop the strikes of a neighbour that has not failed for twice the
    /// longest refusal.
    fn forget_old_strikes(&mut self, now: u32, base: u32) {
        if now.saturating_sub(self.struck_at) >= base.saturating_mul(1 << MAX_STRIKES) {
            self.strikes = 0;
            self.clean_rounds = 0;
        }
    }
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
    /// Count `frame`, pairwise-tagged and directed, as committed to next hop
    /// `dst`, if it carries data.
    ///
    /// The dispatcher calls this once a tagged frame has at least one
    /// interface to go out on, and not before. A frame the link then loses
    /// (a full radio queue, a send error) still counts, since that is real
    /// loss toward the neighbour. A `dst` with no live key is ignored: no frame
    /// could have been tagged for it.
    pub fn note_directed_sent(&mut self, dst: Mac, frame: &[u8]) {
        if !carries_data(frame) {
            return;
        }
        if let Some(row) = self.live_row(dst) {
            row.sent = row.sent.wrapping_add(1);
        }
    }

    /// Take back one [`note_directed_sent`](Self::note_directed_sent) of
    /// `frame` toward `dst`, for a frame that was committed and then never
    /// left this node. The neighbour could only report it missing.
    ///
    /// The simulator's captured relay calls this for the data it swallows: its
    /// firmware would not blame the next hop for what it dropped itself.
    pub fn void_directed_sent(&mut self, dst: Mac, frame: &[u8]) {
        if !carries_data(frame) {
            return;
        }
        if let Some(row) = self.live_row(dst) {
            row.sent = row.sent.wrapping_sub(1);
        }
    }

    /// Count `frame`, directed and from `src` under identity `ed_pubkey`, as
    /// accepted, if it carries data. Called only from [`verify_directed`](Self::verify_directed)'s
    /// `Accepted` arm, which passes the identity of the live key that checked
    /// the tag. Taking it from there rather than looking `src` up again keeps
    /// the receive path at one search of the key table (design 36 §4.7).
    pub(super) fn note_directed_accepted(&mut self, src: Mac, ed_pubkey: [u8; 32], frame: &[u8]) {
        if !carries_data(frame) {
            return;
        }
        if let Some(row) = self.ledger_row(src, ed_pubkey) {
            row.accepted = row.accepted.wrapping_add(1);
        }
    }

    /// Note that a challenge to `neighbor` is going out now, so its answer is
    /// judged on what was sent before it. `None` when there is no row for it
    /// and none can be made.
    pub(super) fn note_asked(&mut self, neighbor: Mac) -> Option<()> {
        let row = self.live_row(neighbor)?;
        row.asked = row.sent;
        Some(())
    }

    /// Whether `neighbor` is being refused for failing its delivery check.
    pub fn is_quarantined(&self, neighbor: Mac) -> bool {
        let (now, base) = (self.now.as_secs() as u32, self.quarantine_base());
        self.delivery
            .iter()
            .any(|r| r.mac == neighbor && r.quarantined(now, base))
    }

    /// Judge `report`, from a genuine proof response of `neighbor`'s, and say
    /// whether the response counts as a proof (design 36 §4.4).
    ///
    /// With no baseline, or one from another run of the neighbour's count, the
    /// report only sets one and the answer is `false`: a proof that cannot be
    /// judged must not be a way round the check.
    ///
    /// A neighbour that fails is refused from here on
    /// ([`is_quarantined`](Self::is_quarantined)) but still proven, so that it
    /// can be used where there is no other way (§4.6). It is judged on what it
    /// is sent then too, and failing again starts a longer refusal.
    ///
    /// A refusal counts from now, or from when the neighbour's proof must have
    /// lapsed if it answered nothing for longer than that. One that was out of
    /// reach has carried nothing since, so it has served that time already. A
    /// relay that falls silent on purpose gains nothing: it gets the same
    /// strike and is off the route for as long.
    pub(super) fn judge_delivery(&mut self, neighbor: Mac, report: DeliveryReport) -> bool {
        let (now, base) = (self.now.as_secs() as u32, self.quarantine_base());
        let proof_lasts = self.key_hold;
        let Some(row) = self.live_row(neighbor) else {
            return false;
        };
        let last_answer = core::mem::replace(&mut row.answered_at, now);
        row.forget_old_strikes(now, base);
        let latest = Baseline {
            sent: row.asked,
            report,
        };
        let Some(last) = row
            .baseline
            .filter(|b| b.report.epoch == latest.report.epoch)
        else {
            let first = row.baseline.is_none();
            row.baseline = Some(latest);
            self.count_started = first;
            return false;
        };
        let sent = latest.sent.wrapping_sub(last.sent);
        let accepted = latest.report.accepted.wrapping_sub(last.report.accepted);
        if sent < MIN_SAMPLE {
            // Too few to judge. The baseline stays, so they add up.
            return true;
        }
        row.baseline = Some(latest);
        let subject = Subject::Node(NodeId::new(&neighbor.0));
        if u64::from(accepted) * DELIVERY_FLOOR_DEN >= u64::from(sent) {
            row.clean_rounds += 1;
            if row.clean_rounds >= FORGIVE_AFTER {
                row.clean_rounds = 0;
                row.strikes = row.strikes.saturating_sub(1);
            }
            wayfinder_alarm::clear(AlarmKind::NextHopNotDelivering, &subject);
            return true;
        }
        row.clean_rounds = 0;
        row.strikes = (row.strikes + 1).min(MAX_STRIKES);
        row.struck_at = now.min(last_answer.saturating_add(proof_lasts));
        tracing::debug!(
            ?neighbor,
            sent,
            accepted,
            strikes = row.strikes,
            "auth: next hop is not delivering"
        );
        alarm!(
            Severity::Warning,
            AlarmKind::NextHopNotDelivering,
            subject,
            "sent={} arrived={}",
            sent,
            accepted
        );
        true
    }

    /// Seconds the first refusal lasts: [`QUARANTINE_INTERVALS`] of the
    /// intervals at which a proof is renewed. The router sets `key_hold` from
    /// a proof's lifetime, which is [`batman::MAX_MISSED_PROOFS`] of them.
    fn quarantine_base(&self) -> u32 {
        (self.key_hold / batman::MAX_MISSED_PROOFS)
            .max(1)
            .saturating_mul(QUARANTINE_INTERVALS)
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
    /// the ledger full, a new row takes the slot of [`evictable`](Self::evictable).
    ///
    /// `None` without a nonce session, once the nonce counter a new row's epoch
    /// draws from is exhausted, or when no row may be evicted.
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
                        let i = self.evictable()?;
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

    /// The row a full ledger gives up: the least recently used one whose
    /// neighbour's key is no longer cached, or failing that the least recently
    /// used of the rest. Rows with strikes go last, and one whose refusal is
    /// still running never does, so that filling the table does not end it.
    ///
    /// Giving up a struck row forgets its strikes. Keeping them all would be
    /// worse: a neighbour with no row cannot prove itself, so failing ones that
    /// filled the table would shut an honest one out until strikes are
    /// forgotten, 640 intervals later. The key comes first because there are as many rows as keys: on
    /// a small board with a changing cache, plain least-recently-used would
    /// take the rows of neighbours in use, whose proofs would then never be
    /// judged and never pass.
    fn evictable(&mut self) -> Option<usize> {
        let (now, base) = (self.now.as_secs() as u32, self.quarantine_base());
        for row in &mut self.delivery {
            row.forget_old_strikes(now, base);
        }
        let row = self
            .delivery
            .iter()
            .enumerate()
            .filter(|(_, r)| !r.quarantined(now, base))
            .min_by_key(|(_, r)| (r.strikes > 0, self.has_live_key(r.mac), r.last_used))
            .map(|(i, _)| i);
        if row.is_none() {
            tracing::trace!("auth: delivery ledger full of failing neighbors");
        }
        row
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
            asked: 0,
            baseline: None,
            strikes: 0,
            clean_rounds: 0,
            struck_at: 0,
            answered_at: self.now.as_secs() as u32,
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
    const UNICAST: [u8; 4] = [
        BatmanPacketType::Unicast.as_u8(),
        BATMAN_VERSION,
        0xAB,
        0xCD,
    ];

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
            a.note_directed_sent(mac(3), &UNICAST);
        }
        assert_eq!(a.delivery_counts(mac(3)), counts(3, 0));
    }

    /// A frame that never left is not charged to the neighbour.
    #[test]
    fn a_voided_frame_is_not_counted() {
        let mut pair = Pair::proven();
        pair.data(20, 4);
        for _ in 0..16 {
            pair.a.void_directed_sent(mac(3), &UNICAST);
        }
        assert_eq!(pair.a.delivery_counts(mac(3)).map(|c| c.sent), Some(4));
        assert!(pair.round());
        assert_eq!(pair.strikes(), 0);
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
        a.note_directed_sent(mac(9), &UNICAST);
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
            a.note_directed_sent(mac(3), &UNICAST);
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
            a.note_directed_sent(mac(3), &UNICAST);
        }
        // The same state the release points (expiry, revocation, reboot)
        // leave once another key is admitted at the address.
        let slot = a
            .neighbors
            .iter_mut()
            .find(|n| n.cert.mac == mac(3))
            .expect("mac(3) is cached");
        slot.cert.ed_pubkey = [0x77; 32];

        a.note_directed_sent(mac(3), &UNICAST);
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

    /// Frames a relay carries to look healthy are not evidence that data
    /// arrives, so neither side counts them.
    #[test]
    fn control_frames_are_not_counted() {
        let (mut a, mut b) = peered();
        for control in [
            BatmanPacketType::NextHopChallenge,
            BatmanPacketType::EchoRequest,
            BatmanPacketType::RenewReq,
        ] {
            let frame = [control.as_u8(), BATMAN_VERSION, 0, 0];
            let trailer = tag(&mut a, &frame);
            a.note_directed_sent(mac(3), &frame);
            assert!(b.verify_directed(mac(2), &frame, &trailer));
        }
        assert_eq!(a.delivery_counts(mac(3)).map_or(0, |c| c.sent), 0);
        assert_eq!(b.delivery_counts(mac(2)).map_or(0, |c| c.accepted), 0);
    }

    // --- the check (design 36 §4.4-§4.6, tests of §5.4) --------------------

    /// Two members and a clock, with the proof interval at 2 s, so that the
    /// first refusal lasts 20 s.
    struct Pair {
        a: OgmAuth,
        b: OgmAuth,
        at: u64,
    }

    const BASE: u64 = 20;

    impl Pair {
        fn new() -> Self {
            let authority = Authority::from_seed(&[1; 32], 0xABCD);
            let mut a = member(&authority, 2, mac(2), 1_000_000);
            let mut b = member(&authority, 3, mac(3), 1_000_000);
            mutual_verify(&mut a, mac(2), &mut b, mac(3));
            a.set_key_hold(Duration::from_secs(6));
            Pair { a, b, at: 100 }
        }

        fn wait(&mut self, secs: u64) {
            self.at += secs;
            for node in [&mut self.a, &mut self.b] {
                node.set_time(Duration::from_secs(self.at), Clocked::At(self.at));
            }
        }

        /// `a` sends `sent` data frames to `b`, of which the first `arrive`
        /// arrive.
        fn data(&mut self, sent: u32, arrive: u32) {
            for i in 0..sent {
                let trailer = tag(&mut self.a, &UNICAST);
                self.a.note_directed_sent(mac(3), &UNICAST);
                if i < arrive {
                    assert!(self.b.verify_directed(mac(2), &UNICAST, &trailer));
                }
            }
        }

        /// One proof round, two seconds on: whether `b` is proven.
        fn answer(&mut self) -> bool {
            self.wait(2);
            let nonce = self.a.issue_challenge(mac(3)).expect("a live neighbour");
            let body = self.b.answer_challenge(mac(2), &nonce).expect("live");
            self.a.verify_challenge_response(mac(3), &body)
        }

        /// The same: whether `b` is proven and not refused.
        fn round(&mut self) -> bool {
            self.answer() && !self.a.is_quarantined(mac(3))
        }

        /// Both rounds a new neighbour takes to be credited.
        fn proven() -> Self {
            let mut pair = Self::new();
            assert!(!pair.round(), "the first answer only sets the baseline");
            assert!(pair.round(), "the second is credited");
            pair
        }

        fn strikes(&self) -> u8 {
            self.a.delivery[0].strikes
        }
    }

    /// The alarms about a failing next hop that `f` leaves standing.
    fn failing_alarms(f: impl FnOnce()) -> usize {
        alarms_raised_by(f)
            .iter()
            .filter(|a| a.kind == AlarmKind::NextHopNotDelivering)
            .inspect(|a| assert_eq!(a.subject, Subject::Node(NodeId::new(&mac(3).0))))
            .count()
    }

    /// Test 7: the first proof only sets the baseline.
    #[test]
    fn a_first_proof_earns_no_credit_and_the_second_does() {
        Pair::proven();
    }

    /// The answer that only sets a new neighbour's first baseline says so, so
    /// the router can ask for the second at once (wf-7nen). No other answer
    /// does: not a credited one, and not one that starts a count over, which a
    /// neighbour could otherwise do on every answer to be asked without end.
    #[test]
    fn only_a_new_neighbours_first_answer_asks_for_another_at_once() {
        let mut pair = Pair::new();
        assert!(!pair.round(), "the first answer only sets the baseline");
        assert!(pair.a.take_count_started(), "the first answer asks again");
        assert!(!pair.a.take_count_started(), "once");
        assert!(pair.round(), "the second is credited");
        assert!(!pair.a.take_count_started(), "a credited answer does not");
        pair.b.delivery.clear();
        assert!(!pair.round(), "a new run of the count is not credited");
        assert!(
            !pair.a.take_count_started(),
            "nor asked again at once: a count started over is not a new neighbour"
        );
    }

    /// Test 1, at the floor: a quarter is enough, and each window is judged on
    /// its own frames.
    #[test]
    fn a_neighbour_that_receives_a_quarter_passes() {
        let mut pair = Pair::proven();
        for _ in 0..3 {
            pair.data(16, 4);
            assert!(pair.round());
        }
        assert_eq!(pair.strikes(), 0);
    }

    /// Test 2: the wormhole. Control traffic passes, data does not.
    #[test]
    fn a_neighbour_that_receives_no_data_is_refused_and_alarmed() {
        let mut pair = Pair::proven();
        let alarms = failing_alarms(|| {
            pair.data(16, 3);
            assert!(!pair.round());
            assert!(pair.a.is_quarantined(mac(3)));
            // Nothing is sent to a refused neighbour, so with no quarantine the
            // next round would have too little to judge, and pass.
            while pair.at < 100 + 3 * 2 + BASE - 2 {
                assert!(!pair.round(), "still refused at {}", pair.at);
            }
        });
        assert_eq!(alarms, 1);
        pair.wait(2);
        assert!(!pair.a.is_quarantined(mac(3)));
        assert!(pair.round(), "credited again once the refusal is over");
    }

    /// Test 2, the other half: a restarted responder does not end a refusal.
    #[test]
    fn a_new_epoch_does_not_end_a_refusal() {
        let mut pair = Pair::proven();
        pair.data(16, 0);
        assert!(!pair.round());
        pair.b.delivery.clear();
        assert!(!pair.round());
        assert!(!pair.round());
        assert!(pair.a.is_quarantined(mac(3)));
    }

    /// Test 3: a slow flow is judged too, once enough has been sent.
    #[test]
    fn frames_too_few_to_judge_add_up() {
        let mut pair = Pair::proven();
        for _ in 0..3 {
            pair.data(5, 0);
            assert!(pair.round(), "fewer than 16 sent so far");
        }
        pair.data(1, 0);
        assert!(!pair.round(), "the sixteenth");
    }

    /// Frames sent after the challenge left are not in its answer, and must
    /// not be charged to it.
    #[test]
    fn frames_sent_after_the_challenge_wait_for_the_next_one() {
        let mut pair = Pair::proven();
        let nonce = pair.a.issue_challenge(mac(3)).expect("live");
        let body = pair.b.answer_challenge(mac(2), &nonce).expect("live");
        pair.data(40, 40);
        assert!(pair.a.verify_challenge_response(mac(3), &body));
        assert!(pair.round());
        assert_eq!(pair.strikes(), 0);
    }

    /// Test 5: a count that started over is not read as frames lost.
    #[test]
    fn a_restarted_responder_sets_a_new_baseline() {
        let mut pair = Pair::proven();
        pair.data(40, 40);
        pair.b.delivery.clear();
        pair.data(40, 40);
        assert!(!pair.round(), "a new run cannot be judged, so no credit");
        assert_eq!(pair.strikes(), 0);
        pair.data(16, 0);
        assert!(!pair.round(), "judged against the new baseline");
        assert_eq!(pair.strikes(), 1);
    }

    /// Test 6: each failure doubles the refusal, up to the cap.
    #[test]
    fn each_failure_doubles_the_refusal() {
        let mut pair = Pair::proven();
        for doublings in [0, 1, 2, 3, 4, 5, 5] {
            assert!(pair.round(), "it has the route back");
            pair.data(16, 0);
            assert!(!pair.round());
            pair.wait((BASE << doublings) - 1);
            assert!(pair.a.is_quarantined(mac(3)), "after {doublings} doublings");
            pair.wait(1);
            assert!(
                !pair.a.is_quarantined(mac(3)),
                "after {doublings} doublings"
            );
        }
    }

    /// Test 6: eight judged passes take off one strike, and a round with too
    /// little to judge is not one of them.
    #[test]
    fn strikes_are_forgiven_slowly() {
        let mut pair = Pair::proven();
        for _ in 0..2 {
            pair.data(16, 0);
            assert!(!pair.round());
            pair.wait(BASE * 2);
        }
        for left in [2, 1] {
            for _ in 0..FORGIVE_AFTER {
                assert_eq!(pair.strikes(), left);
                assert!(pair.round(), "nothing sent, so not judged");
                pair.data(16, 16);
                assert!(pair.round());
            }
        }
        assert_eq!(pair.strikes(), 0);
    }

    /// A neighbour that has not failed for twice the longest refusal starts
    /// clean, so an idle one does not hold its row for good.
    #[test]
    fn old_strikes_are_forgotten() {
        let mut pair = Pair::proven();
        pair.data(16, 0);
        assert!(!pair.round());
        pair.wait(BASE * 64 - 3);
        assert!(pair.round());
        assert_eq!(pair.strikes(), 1);
        assert!(pair.round());
        assert_eq!(pair.strikes(), 0);
    }

    /// A neighbour that was out of reach has been off the route since its proof
    /// lapsed, and that time counts toward the refusal. It still gets the
    /// strike. (`set_key_hold` rounds the proof's 6 s up to 7.)
    #[test]
    fn time_out_of_reach_counts_toward_the_refusal() {
        let mut pair = Pair::proven();
        pair.data(16, 0);
        pair.wait(7 + BASE - 2);
        assert!(pair.round(), "all of it served");
        assert_eq!(pair.strikes(), 1);

        pair.data(16, 0);
        pair.wait(7 + BASE - 2);
        assert!(!pair.round(), "the second refusal is twice as long");
        pair.wait(BASE - 1);
        assert!(pair.a.is_quarantined(mac(3)));
        pair.wait(1);
        assert!(!pair.a.is_quarantined(mac(3)));
    }

    /// Only silence counts. A neighbour that answers while it is refused, and
    /// fails again on what it was sent as a last resort, waits in full.
    #[test]
    fn an_answering_neighbour_serves_no_time_early() {
        let mut pair = Pair::proven();
        pair.data(16, 0);
        assert!(!pair.round());
        pair.data(16, 0);
        assert!(!pair.round(), "judged on the second sixteen");
        assert_eq!(pair.strikes(), 2);
        pair.wait(2 * BASE - 1);
        assert!(pair.a.is_quarantined(mac(3)));
    }

    /// Test 8: a relay repeating the neighbour's genuine OGMs cannot wipe the
    /// evidence, even once the neighbour's key has been displaced.
    #[test]
    fn re_caching_the_neighbour_does_not_reset_the_check() {
        for displaced in [false, true] {
            let mut pair = Pair::proven();
            pair.data(16, 0);
            if displaced {
                pair.a.neighbors.clear();
            }
            mutual_verify(&mut pair.a, mac(2), &mut pair.b, mac(3));
            assert!(!pair.round(), "displaced: {displaced}");
            assert_eq!(pair.strikes(), 1);
        }
    }

    /// Test 11: a refused neighbour is alarmed and still proven, so it can
    /// carry traffic that has no other way.
    #[test]
    fn a_refused_neighbour_is_alarmed_but_still_proven() {
        let mut pair = Pair::proven();
        let alarms = failing_alarms(|| {
            pair.data(16, 0);
            assert!(pair.answer());
            assert!(pair.a.is_quarantined(mac(3)));
        });
        assert_eq!(alarms, 1);
        assert!(pair.answer(), "for as long as the refusal lasts");
    }

    /// The alarm ends when data arrives again.
    #[test]
    fn a_judged_pass_clears_the_alarm() {
        let mut pair = Pair::proven();
        let alarms = failing_alarms(|| {
            pair.data(16, 0);
            assert!(!pair.round());
            pair.data(16, 16);
            assert!(pair.answer());
        });
        assert_eq!(alarms, 0);
    }

    /// Test 9: a full ledger gives up the row of a neighbour whose key is gone
    /// before one still in use, and never one with strikes.
    #[test]
    fn a_full_ledger_keeps_neighbours_in_use_and_struck_ones() {
        let mut pair = Pair::proven();
        while pair.a.delivery.len() < MAX_NEIGHBOR_KEYS {
            let n = pair.a.delivery.len() as u8 + 10;
            pair.wait(1);
            pair.a.ledger_row(mac(n), [n; 32]).expect("room");
        }
        pair.a.ledger_row(mac(200), [200; 32]).expect("room");
        assert!(
            pair.a.delivery_counts(mac(3)).is_some(),
            "the oldest row, but its key is cached"
        );
        assert!(pair.a.delivery_counts(mac(11)).is_none());

        let now = pair.at as u32;
        for row in &mut pair.a.delivery {
            (row.strikes, row.struck_at) = (1, now);
        }
        assert!(pair.a.ledger_row(mac(201), [201; 32]).is_none());
    }

    /// Enough failing neighbours fill the ledger. One that has served its
    /// refusal makes room, or an honest neighbour that came late could not
    /// prove itself until some strikes were forgotten.
    #[test]
    fn a_ledger_full_of_strikes_makes_room_once_a_refusal_is_over() {
        let mut pair = Pair::proven();
        while pair.a.delivery.len() < MAX_NEIGHBOR_KEYS {
            let n = pair.a.delivery.len() as u8 + 10;
            pair.a.ledger_row(mac(n), [n; 32]).expect("room");
        }
        let now = pair.at as u32;
        for row in &mut pair.a.delivery {
            (row.strikes, row.struck_at) = (2, now);
        }
        pair.a.delivery[5].strikes = 1;
        let served = pair.a.delivery[5].mac;
        pair.wait(BASE - 1);
        assert!(pair.a.ledger_row(mac(201), [201; 32]).is_none());
        pair.wait(1);
        assert!(pair.a.ledger_row(mac(201), [201; 32]).is_some());
        assert_eq!(pair.a.delivery_counts(served), None);
    }
}
