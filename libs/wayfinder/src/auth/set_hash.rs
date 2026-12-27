//! The hash of the revocations this node holds, which each of its OGMs carries
//! in two header bytes, and what the direct neighbours' hashes say: a revocation
//! goes out only in this node's own OGMs, and only on a link where a neighbour's
//! hash differs from its own (design 68 §3.2 to §3.4).

use wayfinder_auth::revocation_set_hash;

use super::*;

/// The bit of the hash that says the sender's list is full, so it can only take
/// in a record by dropping another.
const LIST_FULL: u16 = 1 << 15;

/// How many of a link's `i_max` a neighbour may be silent before its row is
/// dropped.
const SILENT_INTERVALS: u32 = 5;

/// How many offers are followed by a wait of one `i_max`. From the next on,
/// each wait is twice the one before.
///
/// An offer that was lost looks the same as one that did not help. On a busy
/// LoRa channel about half are lost, and doubling from the first left 2% of
/// jammed nodes without a revocation for ten minutes (wf-rwt8).
const SHORT_WAITS: u8 = 6;

/// The longest wait between two offers to a neighbour that still differs, in
/// seconds. As long an agreement starts its waits again from one `i_max`.
const LONGEST_WAIT_SECS: u32 = 3600;

/// How long a neighbour's set must have differed to be reported, in seconds.
/// Shorter than that is a record on its way, or a few lost frames.
const REPORT_AFTER_SECS: u32 = 600;

/// Over time, at most one in this many of a link's settled OGMs, one per
/// `i_max`, carries records for a repair.
///
/// An old OGM replayed from a member that is not there starts a repair, as does
/// a member that goes silent and comes back. This bounds what either can make
/// this node send. A repair is for the whole link, so a neighbour that really
/// lacks a record hears the ones they start.
const REPAIR_SHARE: u32 = 8;

/// How many OGMs with records for a repair a link may send ahead of
/// [`REPAIR_SHARE`]. An honest neighbour's own waits reach this only where one
/// offer takes three OGMs or more, and then its later offers wait for the share.
const REPAIR_BURST: u32 = 16;

/// What a direct neighbour's last hash said, on one link.
#[derive(Debug, Clone, Copy)]
struct HashRow {
    /// The neighbour.
    mac: Mac,
    /// The link it was heard on.
    iface: u8,
    /// Its hash matched this node's.
    agrees: bool,
    /// Its list is full, so an offer would make it drop another record.
    full: bool,
    /// Whole offers made since the wait last started again.
    offers: u8,
    /// It differed when the offer now going out on its link began.
    in_offer: bool,
    /// The number of the last OGM read.
    seqno: u32,
    /// The second at which this row is dropped.
    expires: u32,
    /// The second at which [`agrees`](Self::agrees) last changed.
    since: u32,
    /// The second from which the next offer may start.
    next_offer: u32,
}

/// One received hash, for [`HashRows::note`].
struct Heard {
    /// The neighbour that signed it.
    mac: Mac,
    /// The link it came in on.
    iface: u8,
    /// That link's `i_max` in seconds.
    i_max: u32,
    /// The OGM's number.
    seqno: u32,
    /// Whether the hash matches this node's for the same number.
    agrees: bool,
    /// Whether the neighbour's list is full.
    full: bool,
}

/// What this node's next OGM on a link owes its neighbours there.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Owed {
    /// No records.
    Nothing,
    /// The new ones: those with sends left.
    New,
    /// The whole set, from the record at this index on.
    Repair {
        /// The first record not sent in this offer yet.
        from: usize,
    },
}

/// What a link owes its neighbours as a whole.
///
/// Every instant is in seconds of [`OgmAuth::set_time`]'s monotonic clock.
#[derive(Debug, Clone, Copy)]
struct HashLink {
    /// Until when a neighbour without a row counts as being there.
    rowless_until: u32,
    /// Its `i_max` in seconds, as last given to [`HashRows::note`].
    i_max: u32,
    /// Until when [`REPAIR_SHARE`] has paid for the repair OGMs sent.
    paid_until: u32,
    /// How many of this node's records the offer now going out has sent, or
    /// `None` between offers.
    sent: Option<u16>,
}

impl HashLink {
    /// Nobody heard yet.
    const NEW: Self = Self {
        rowless_until: 0,
        i_max: 0,
        paid_until: 0,
        sent: None,
    };

    /// What one repair OGM costs, in seconds of [`paid_until`](Self::paid_until).
    fn cost(&self) -> u32 {
        self.i_max.saturating_mul(REPAIR_SHARE)
    }
}

/// Which interfaces a neighbour is on.
pub(super) type Links = [bool; crate::MAX_INTERFACES];

/// What each direct neighbour's hash said, at most `N` neighbours and links.
///
/// Every instant is in seconds of [`OgmAuth::set_time`]'s monotonic clock.
pub(super) struct HashRows<const N: usize> {
    /// The rows. A neighbour heard on two links has two.
    rows: HVec<HashRow, N>,
    /// Per interface, what the rows on it share.
    links: [HashLink; crate::MAX_INTERFACES],
    /// Whole sets sent as a repair since startup. Saturates.
    repairs: u32,
    /// The interfaces on which a neighbour without a row differed and had room
    /// since the last offer there. It has no waits of its own, so only
    /// [`REPAIR_SHARE`] spaces its offers.
    rowless_lacks: Links,
}

impl<const N: usize> HashRows<N> {
    /// No neighbour heard yet.
    pub(super) const fn new() -> Self {
        Self {
            rows: HVec::new(),
            links: [HashLink::NEW; crate::MAX_INTERFACES],
            repairs: 0,
            rowless_lacks: [false; crate::MAX_INTERFACES],
        }
    }

    /// Take in a neighbour's hash, at second `now`. Returns whether every
    /// neighbour on that link now agrees, so no record is new there any more.
    fn note(&mut self, now: u32, heard: Heard) -> bool {
        let link = usize::from(heard.iface);
        let expires = now.saturating_add(heard.i_max.saturating_mul(SILENT_INTERVALS));
        self.rows.retain(|r| r.expires > now);
        self.links[link].i_max = heard.i_max;
        if let Some(row) = self
            .rows
            .iter_mut()
            .find(|r| r.mac == heard.mac && r.iface == heard.iface)
        {
            // An OGM no newer than the last is one recorded earlier, or from a
            // neighbour that restarted and counts from 1 again. Believed only
            // if it differs: at worst that starts a repair nobody needs, where
            // ignoring it could leave a neighbour without a revocation.
            let newer = heard.seqno.wrapping_sub(row.seqno).cast_signed() > 0;
            if !newer && heard.agrees {
                return false;
            }
            // Only a long agreement starts the waits again. If any did, a
            // neighbour could switch between agreeing and not, and be sent the
            // whole set each time.
            if !heard.agrees && row.agrees && now.saturating_sub(row.since) >= LONGEST_WAIT_SECS {
                row.offer_at_once();
            }
            if heard.agrees != row.agrees {
                row.since = now;
            }
            row.agrees = heard.agrees;
            // Likewise, one no newer may say that there is room, not that
            // there is none.
            row.full = heard.full && (newer || row.full);
            if newer {
                row.seqno = heard.seqno;
                row.expires = expires;
            }
        } else {
            let row = HashRow {
                mac: heard.mac,
                iface: heard.iface,
                agrees: heard.agrees,
                full: heard.full,
                offers: 0,
                in_offer: false,
                seqno: heard.seqno,
                expires,
                since: now,
                next_offer: 0,
            };
            if self.rows.push(row).is_err() {
                // One that differs takes the place of one that agrees. Whichever
                // is left out makes its link repeat new records blindly.
                let agreeing = self.rows.iter_mut().find(|r| r.agrees && !heard.agrees);
                let (link, until) = match agreeing {
                    Some(slot) => {
                        let old = core::mem::replace(slot, row);
                        (usize::from(old.iface), old.expires)
                    }
                    None => {
                        self.rowless_lacks[link] |= !heard.agrees && !heard.full;
                        (link, expires)
                    }
                };
                let rowless = &mut self.links[link].rowless_until;
                *rowless = (*rowless).max(until);
            }
        }
        let link = usize::from(heard.iface);
        self.rows
            .iter()
            .filter(|r| r.iface == heard.iface)
            .all(|r| r.agrees)
            && self.links[link].rowless_until <= now
    }

    /// This node learned a record that revokes `revoked`, at second `now`: nobody else is known to
    /// hold the new set, and that node's rows go.
    ///
    /// Its links repeat the record blindly instead. It should hear that it was
    /// revoked, so that it stops sending, and its answer cannot be read.
    pub(super) fn set_changed(&mut self, now: u32, revoked: Mac) {
        for row in self.rows.iter().filter(|r| r.mac == revoked) {
            let until = &mut self.links[usize::from(row.iface)].rowless_until;
            *until = (*until).max(row.expires);
        }
        self.rows.retain(|r| r.mac != revoked);
        for row in &mut self.rows {
            if row.agrees {
                row.since = now;
            }
            row.agrees = false;
            row.offer_at_once();
        }
        self.restart_offers();
    }

    /// The list of records was reordered, and [`HashLink::sent`] counts by
    /// position: every offer under way starts again from the first record.
    pub(super) fn restart_offers(&mut self) {
        for link in &mut self.links {
            link.sent = link.sent.map(|_| 0);
        }
    }

    /// The interfaces with a neighbour at second `now`, or all of them if there
    /// is none anywhere.
    pub(super) fn links_in_use(&self, now: u32) -> Links {
        let mut links = self.links.map(|link| link.rowless_until > now);
        for row in self.rows.iter().filter(|r| r.expires > now) {
            links[usize::from(row.iface)] = true;
        }
        if links.contains(&true) {
            links
        } else {
            [true; crate::MAX_INTERFACES]
        }
    }

    /// What the OGM leaving on `iface_idx` at second `now` should carry.
    /// `has_new` is whether any record has sends left there.
    ///
    /// Begins an offer if one is due and [`REPAIR_SHARE`] allows it.
    pub(super) fn owed(&mut self, now: u32, iface_idx: usize, has_new: bool) -> Owed {
        let Some(link) = self.links.get_mut(iface_idx) else {
            return Owed::Nothing;
        };
        let mut differing = self
            .rows
            .iter_mut()
            .filter(|r| usize::from(r.iface) == iface_idx && !r.agrees && r.expires > now);
        if has_new {
            return if link.rowless_until > now || differing.next().is_some() {
                Owed::New
            } else {
                Owed::Nothing
            };
        }
        let rowless_lacks = self.rowless_lacks[iface_idx];
        if let Some(sent) = link.sent {
            if rowless_lacks || differing.any(|r| r.in_offer) {
                return Owed::Repair { from: sent.into() };
            }
            // Whoever it was for agrees by now, or is gone.
            link.sent = None;
        }
        if link.paid_until.saturating_sub(now) >= link.cost().saturating_mul(REPAIR_BURST) {
            return Owed::Nothing;
        }
        let mut due = rowless_lacks;
        for row in self
            .rows
            .iter_mut()
            .filter(|r| usize::from(r.iface) == iface_idx)
        {
            row.in_offer = !row.agrees && row.expires > now && row.wants_offer(now);
            due |= row.in_offer;
        }
        if !due {
            return Owed::Nothing;
        }
        link.sent = Some(0);
        Owed::Repair { from: 0 }
    }

    /// The OGM leaving on `iface_idx` at second `now` carried the records from
    /// index `from` up to `to`, out of `held`.
    pub(super) fn offered(
        &mut self,
        now: u32,
        iface_idx: usize,
        from: usize,
        to: usize,
        held: usize,
    ) {
        let Some(link) = self.links.get_mut(iface_idx) else {
            return;
        };
        if to > from {
            link.paid_until = link.paid_until.max(now).saturating_add(link.cost());
        }
        if to < held {
            link.sent = Some(u16::try_from(to).unwrap_or(u16::MAX));
            return;
        }
        link.sent = None;
        // With no records, the offer sent nothing. It ends only so that the
        // neighbours' waits go on.
        let mut completed = core::mem::take(&mut self.rowless_lacks[iface_idx]) && held > 0;
        for row in self
            .rows
            .iter_mut()
            .filter(|r| usize::from(r.iface) == iface_idx && r.in_offer && !r.agrees)
        {
            let wait = link
                .i_max
                .checked_shl((row.offers + 1).saturating_sub(SHORT_WAITS).into())
                .map_or(LONGEST_WAIT_SECS, |w| w.min(LONGEST_WAIT_SECS));
            row.next_offer = now.saturating_add(wait);
            // Past this many doublings every wait is the longest one.
            row.offers = (row.offers + 1).min(SHORT_WAITS + 12);
            if held == 0 {
                continue;
            }
            completed = true;
            tracing::debug!(
                neighbor = ?row.mac,
                iface_idx,
                differs_for_secs = now.saturating_sub(row.since),
                "auth: sent all revocations to a neighbor whose set differs"
            );
        }
        if completed {
            self.repairs = self.repairs.saturating_add(1);
        }
    }

    /// How many neighbours still heard at second `now` have differed for
    /// [`REPORT_AFTER_SECS`] or longer.
    fn long_differing(&self, now: u32) -> usize {
        let long = |r: &&HashRow| {
            !r.agrees && r.expires > now && now.saturating_sub(r.since) >= REPORT_AFTER_SECS
        };
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| long(r))
            // One row per neighbour, whatever links it is heard on.
            .filter(|(at, r)| !self.rows[..*at].iter().any(|o| o.mac == r.mac && long(&o)))
            .count()
    }
}

impl HashRow {
    /// Start the waits again, with an offer now.
    fn offer_at_once(&mut self) {
        self.offers = 0;
        self.next_offer = 0;
    }

    /// Whether an offer to this neighbour may be sent at second `now`, given
    /// that it differs.
    fn wants_offer(&self, now: u32) -> bool {
        !self.full && now >= self.next_offer
    }
}

/// `d` in whole seconds, rounded up.
fn secs_up(d: Duration) -> u32 {
    u32::try_from(d.as_millis().div_ceil(1000)).unwrap_or(u32::MAX)
}

impl<
    const MAX_NEIGHBOR_KEYS: usize,
    const MAX_REVOKED: usize,
    const MAX_IN_FLIGHT_CERT_REQUESTS: usize,
    const MAX_PENDING_REPLIES: usize,
> OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS, MAX_PENDING_REPLIES>
{
    /// How many direct neighbours have held another set of revocations than this
    /// node for ten minutes or longer, at `now` on [`set_time`](Self::set_time)'s
    /// monotonic clock.
    ///
    /// Such a neighbour may still accept a revoked member, or know of a
    /// revocation that this node lacks: the hash does not say which. Not
    /// counted: a neighbour the table had no row for, and a revoked node.
    pub fn revocation_mismatch_neighbors(&self, now: Duration) -> usize {
        self.hash_rows
            .long_differing(u32::try_from(now.as_secs()).unwrap_or(u32::MAX))
    }

    /// How many times this node has sent its whole set of revocations again,
    /// because a neighbour still differed after a record's first sends.
    pub fn revocation_repairs(&self) -> u32 {
        self.hash_rows.repairs
    }

    /// What this node's OGM numbered `seqno` says about the revocations it
    /// holds: [`revocation_set_hash`] in the low 15 bits and [`LIST_FULL`], or 0
    /// if none is live.
    pub(super) fn revocation_hash(&self, seqno: u32) -> u16 {
        let Some(digests) = self.revocations.live_digests(self.wall) else {
            return 0;
        };
        let full = if self.revocations.is_full() {
            LIST_FULL
        } else {
            0
        };
        revocation_set_hash(seqno, digests) | full
    }

    /// Read the hash in `ogm`, which [`verify_ogm`](Self::verify_ogm) has just
    /// accepted from link source `src` on `iface_idx`, whose OGM schedule backs
    /// off to `i_max`.
    ///
    /// A relayed copy is ignored: its hash is not a direct neighbour's. Call
    /// this after `verify_ogm`, which takes in the records the OGM carries, so
    /// the two sets are compared as its sender left them.
    pub(crate) fn note_neighbor_hash(
        &mut self,
        src: Mac,
        iface_idx: usize,
        i_max: Duration,
        ogm: &[u8],
    ) {
        let Ok((header, _)) = BatmanOgmPacket::ref_from_prefix(ogm) else {
            return;
        };
        let Ok(iface) = u8::try_from(iface_idx) else {
            return;
        };
        if header.orig != src || iface_idx >= crate::MAX_INTERFACES {
            return;
        }
        let seqno = u32::from_be(header.seqno);
        let theirs = u16::from_be_bytes([header.flags, header.reserved]);
        let ours = self.revocation_hash(seqno);
        let heard = Heard {
            mac: src,
            iface,
            i_max: secs_up(i_max).max(1),
            seqno,
            agrees: (theirs ^ ours) & !LIST_FULL == 0,
            full: theirs & LIST_FULL != 0,
        };
        if self.hash_rows.note(self.now_secs(), heard) {
            self.revocations.settle(iface_idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::*;
    use super::HashRows;
    use super::Heard;
    use super::LIST_FULL;
    use super::Owed;
    use super::REPAIR_BURST;
    use super::REPAIR_SHARE;
    use wayfinder_auth::Authority;

    /// The header byte with the `full` bit and the hash's high bits.
    const HI: usize = 3;
    /// The header byte with the hash's low bits.
    const LO: usize = 14;

    fn authority() -> Authority {
        Authority::from_seed(&[1; 32], 0xABCD)
    }

    /// `auth`'s signed OGM number `seqno`.
    fn signed_ogm(auth: &mut OgmAuth, seqno: u32) -> ([u8; 512], usize) {
        let (mut buf, len) = bare_ogm(Mac(auth.cert.node_mac), seqno);
        let len = auth.augment_ogm(0, &mut buf, len).expect("augment");
        (buf, len)
    }

    /// The two hash bytes of `auth`'s OGM number `seqno`.
    fn hash(auth: &mut OgmAuth, seqno: u32) -> u16 {
        let (buf, _) = signed_ogm(auth, seqno);
        u16::from_be_bytes([buf[HI], buf[LO]])
    }

    fn revoke(auth: &mut OgmAuth, n: u8, not_after: u64) {
        assert!(auth.ingest_revocation(&authority().revoke(mac(n), 50, not_after)));
    }

    #[test]
    fn a_node_that_holds_no_revocation_sends_zero() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        assert_eq!(hash(&mut a, 7), 0);
    }

    /// The order the records arrived in must not matter: two neighbours rarely
    /// learn them in the same one.
    #[test]
    fn nodes_with_the_same_revocations_send_the_same_hash() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        let mut b = member(&authority(), 3, mac(3), 1000);
        for n in [7, 8, 9] {
            revoke(&mut a, n, 1000);
        }
        for n in [9, 7, 8] {
            revoke(&mut b, n, 1000);
        }
        let held = hash(&mut a, 7);
        assert_ne!(held, 0);
        assert_eq!(held, hash(&mut b, 7));
    }

    /// Each step is a different set, a newer record for a MAC already held
    /// included.
    #[test]
    fn a_change_to_the_set_changes_the_hash() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        revoke(&mut a, 7, 1000);
        let one = hash(&mut a, 7);
        revoke(&mut a, 8, 1000);
        let two = hash(&mut a, 7);
        assert!(a.ingest_revocation(&authority().revoke(mac(8), 60, 1000)));
        let newer = hash(&mut a, 7);
        assert_ne!(one, two);
        assert_ne!(two, newer);
        assert_ne!(one, newer);
    }

    /// 15 bits is short enough for two sets to share a hash by chance, so the
    /// next OGM must not repeat it.
    #[test]
    fn the_hash_differs_from_one_ogm_to_the_next() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        revoke(&mut a, 7, 1000);
        assert_ne!(hash(&mut a, 7), hash(&mut a, 8));
    }

    #[test]
    fn a_full_list_sets_the_top_bit() {
        let kp = Keypair::from_seed(&[2; 32]);
        let cert = authority().issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut a: OgmAuth<4, 2, 2, 2> =
            OgmAuth::with_capacities(kp, cert, authority().trust_anchor());
        a.set_time(Duration::from_secs(100), Clocked::At(100));
        let mut full = |n| {
            assert!(a.ingest_revocation(&authority().revoke(mac(n), 50, 1000)));
            let (mut buf, len) = bare_ogm(mac(2), 7);
            a.augment_ogm(0, &mut buf, len).expect("augment");
            assert_ne!(u16::from_be_bytes([buf[HI], buf[LO]]) & 0x7fff, 0);
            buf[HI] & 0x80 != 0
        };
        assert!(!full(7), "one of two places taken");
        assert!(full(8), "both places taken");
    }

    /// Neighbours prune an expired record at slightly different times, and must
    /// not offer it to each other then.
    #[test]
    fn a_record_about_to_expire_is_not_counted() {
        let mut a = member(&authority(), 2, mac(2), 5000);
        revoke(&mut a, 7, 400);
        assert_eq!(hash(&mut a, 7), 0, "300 s left at t = 100");
        a.set_time(Duration::from_secs(101), Clocked::Unknown);
        assert_ne!(hash(&mut a, 7), 0, "no clock, so no proof it expires");
    }

    /// Signed at no cost in bytes: a relay copies both bytes unchanged.
    #[test]
    fn a_changed_hash_is_rejected() {
        for byte in [HI, LO] {
            let mut a = member(&authority(), 2, mac(2), 1000);
            let mut b = member(&authority(), 3, mac(3), 1000);
            let (mut buf, len) = signed_ogm(&mut a, 7);
            buf[byte] ^= 1;
            assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
        }
    }

    /// `verify_ogm` skips the signature check for a copy of the OGM it last
    /// checked. A copy with another hash is not one.
    #[test]
    fn a_changed_hash_on_a_repeated_copy_is_rejected() {
        for byte in [HI, LO] {
            let mut a = member(&authority(), 2, mac(2), 1000);
            let mut b = member(&authority(), 3, mac(3), 1000);
            let (mut buf, len) = signed_ogm(&mut a, 7);
            assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);
            buf[byte] ^= 1;
            assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
        }
    }

    /// The hash covers the records the OGM itself carries, so a receiver compares
    /// after taking them in.
    #[test]
    fn an_ogm_with_a_hash_verifies_and_its_records_give_the_same_hash() {
        let mut a = member(&authority(), 2, mac(2), 1000);
        let mut b = member(&authority(), 3, mac(3), 1000);
        revoke(&mut a, 7, 1000);
        hears_neighbor_without_revocations(&mut a, 3, 0);
        let (buf, len) = signed_ogm(&mut a, 7);
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);
        assert_ne!(buf[LO] | buf[HI], 0);
        assert_eq!(hash(&mut b, 7), u16::from_be_bytes([buf[HI], buf[LO]]));
    }

    // --- which OGMs carry records (design 68 §3.3 and §3.4) ----------------

    /// The `i_max` of every link in these tests, in seconds.
    const I_MAX: u64 = 20;

    /// What a neighbour's hash says, as [`says`] sends it.
    #[derive(Clone, Copy)]
    enum Says {
        /// The same set as the node under test.
        Same,
        /// No revocation at all.
        Nothing,
        /// Another set, and room for more.
        Other,
        /// Another set, and no room for more.
        Full,
    }

    /// `a` hears OGM number `seqno` straight from neighbour `n` on `iface`.
    fn says<const K: usize, const R: usize>(
        a: &mut OgmAuth<K, R, 2, 2>,
        n: u8,
        iface: usize,
        seqno: u32,
        what: Says,
    ) {
        let (mut ogm, len) = bare_ogm(mac(n), seqno);
        let hash = match what {
            Says::Same => a.revocation_hash(seqno) & !LIST_FULL,
            Says::Nothing => 0,
            Says::Other => !LIST_FULL & (a.revocation_hash(seqno) ^ 1),
            Says::Full => LIST_FULL | (a.revocation_hash(seqno) ^ 1),
        };
        [ogm[HI], ogm[LO]] = hash.to_be_bytes();
        a.note_neighbor_hash(mac(n), iface, Duration::from_secs(I_MAX), &ogm[..len]);
    }

    /// The nodes whose revocations `a`'s next OGM on `iface` carries, when a
    /// frame there holds `room` records.
    fn carried_in<const K: usize, const R: usize>(
        a: &mut OgmAuth<K, R, 2, 2>,
        iface: usize,
        room: usize,
    ) -> Vec<u8> {
        let (mut buf, len) = bare_ogm(mac(2), 1);
        let signed = len + 2 * TVLV_HDR + MembershipCert::SERIALIZED_LEN + SIG_LEN;
        let cap = signed + room * (TVLV_HDR + REVOKE_LEN);
        let len = a.augment_ogm(iface, &mut buf[..cap], len);
        let tail = &buf[OGM_HDR..len.expect("augment")];
        iter_tvlv(tail, TvlvType::Revoke)
            .map(|value| {
                let record = RevocationRecord::from_bytes(value).expect("a record");
                (3..20)
                    .find(|&n| mac(n).0 == record.node_mac)
                    .expect("a test address")
            })
            .collect()
    }

    /// Everything `a`'s next OGM on link 0 carries.
    fn carried<const K: usize, const R: usize>(a: &mut OgmAuth<K, R, 2, 2>) -> Vec<u8> {
        carried_in(a, 0, 2)
    }

    /// Node 2 at t = 100 s, with room for `K` neighbours and `R` revocations.
    fn node<const K: usize, const R: usize>() -> OgmAuth<K, R, 2, 2> {
        let kp = Keypair::from_seed(&[2; 32]);
        let cert = authority().issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, FAR);
        let mut auth = OgmAuth::with_capacities(kp, cert, authority().trust_anchor());
        at(&mut auth, 100);
        auth
    }

    /// Later than any instant these tests reach.
    const FAR: u64 = 1_000_000;

    fn at<const K: usize, const R: usize>(a: &mut OgmAuth<K, R, 2, 2>, secs: u64) {
        a.set_time(Duration::from_secs(secs), Clocked::At(secs));
    }

    fn learns<const K: usize, const R: usize>(a: &mut OgmAuth<K, R, 2, 2>, n: u8) {
        assert!(a.ingest_revocation(&authority().revoke(mac(n), 50, FAR)));
    }

    /// The common case: one send, one answer, silence.
    #[test]
    fn a_new_record_is_sent_until_the_neighbor_has_it() {
        let mut a = node::<4, 4>();
        says(&mut a, 3, 0, 1, Says::Same);
        assert_eq!(carried(&mut a), [], "nothing is revoked");

        learns(&mut a, 9);
        assert_eq!(carried(&mut a), [9]);
        assert_eq!(carried(&mut a), [9], "no answer yet");
        says(&mut a, 3, 0, 2, Says::Same);
        assert_eq!(carried(&mut a), []);
    }

    #[test]
    fn a_node_that_hears_no_neighbor_sends_no_record() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        assert_eq!(carried(&mut a), []);
    }

    #[test]
    fn a_record_goes_out_only_on_links_where_a_neighbor_lacks_it() {
        let mut a = node::<4, 4>();
        says(&mut a, 3, 0, 1, Says::Same);
        says(&mut a, 4, 1, 1, Says::Same);
        learns(&mut a, 9);
        says(&mut a, 3, 0, 2, Says::Same);
        assert_eq!(carried_in(&mut a, 0, 2), []);
        assert_eq!(carried_in(&mut a, 1, 2), [9]);
        assert_eq!(carried_in(&mut a, 2, 2), [], "nobody is there");
    }

    /// A neighbour that still differs once nothing is new gets the whole set at
    /// intervals of one `i_max` first, since an offer may be lost, then growing
    /// ones, up to one an hour.
    ///
    /// On the rows alone, since signing an OGM for each step is slow.
    #[test]
    fn repair_repeats_every_i_max_then_backs_off_to_an_hour() {
        let mut rows = HashRows::<4>::new();
        let mut offers = Vec::new();
        for (seqno, now) in (100..30_000).step_by(10).enumerate() {
            rows.note(
                now,
                Heard {
                    mac: mac(3),
                    iface: 0,
                    i_max: I_MAX as u32,
                    seqno: seqno as u32,
                    agrees: false,
                    full: false,
                },
            );
            if let Owed::Repair { from } = rows.owed(now, 0, false) {
                rows.offered(now, 0, from, 1, 1);
                offers.push(now);
            }
        }
        assert_eq!(offers[0], 100, "the first offer does not wait");
        let gaps: Vec<_> = offers.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(gaps[..6], [20; 6]);
        assert_eq!(gaps[6..13], [40, 80, 160, 320, 640, 1280, 2560]);
        assert!(gaps[13..].iter().all(|&gap| gap == 3600), "{gaps:?}");
        assert!(gaps.len() > 15);
    }

    /// The case of #296: a node that heard nothing while the record was new.
    #[test]
    fn a_neighbor_that_was_jammed_for_all_the_sends_is_repaired() {
        let mut a = node::<4, 4>();
        says(&mut a, 3, 0, 1, Says::Same);
        learns(&mut a, 9);
        says(&mut a, 4, 0, 1, Says::Same);
        for _ in 0..20 {
            carried(&mut a);
        }
        // Silent for longer than its row lasts.
        at(&mut a, 100 + 6 * I_MAX);
        says(&mut a, 4, 0, 2, Says::Same);
        assert_eq!(carried(&mut a), []);
        says(&mut a, 3, 0, 9, Says::Nothing);
        assert_eq!(carried(&mut a), [9]);
    }

    /// One whole offer is every record once, however little fits in each OGM.
    #[test]
    fn an_offer_covers_a_set_larger_than_one_ogm() {
        for room in [1, 2] {
            let mut a = node::<4, 8>();
            for n in 10..15 {
                learns(&mut a, n);
            }
            says(&mut a, 4, 0, 1, Says::Same);
            says(&mut a, 3, 0, 1, Says::Nothing);
            let mut offer = Vec::new();
            for _ in 0..8 {
                offer.extend(carried_in(&mut a, 0, room));
            }
            assert_eq!(offer, [10, 11, 12, 13, 14], "room for {room}");
        }
    }

    /// Nor do they share the 6 sends of a new record.
    #[test]
    fn each_link_gets_all_the_sends_of_a_new_record() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1, Says::Full);
        says(&mut a, 4, 1, 1, Says::Full);
        let mut sends = [0; 2];
        for _ in 0..20 {
            for (iface, sends) in sends.iter_mut().enumerate() {
                *sends += carried_in(&mut a, iface, 2).len();
            }
        }
        assert_eq!(sends, [usize::from(REVOKE_FLOOD_BUDGET); 2]);
    }

    /// Each link's offer covers the set by itself.
    #[test]
    fn offers_on_two_links_do_not_take_records_from_each_other() {
        let mut a = node::<4, 8>();
        for n in 10..14 {
            learns(&mut a, n);
        }
        says(&mut a, 5, 0, 1, Says::Same);
        says(&mut a, 6, 1, 1, Says::Same);
        says(&mut a, 3, 0, 1, Says::Nothing);
        says(&mut a, 4, 1, 1, Says::Nothing);
        let mut offers = [Vec::new(), Vec::new()];
        for _ in 0..6 {
            for (iface, offer) in offers.iter_mut().enumerate() {
                offer.extend(carried_in(&mut a, iface, 1));
            }
        }
        assert_eq!(offers, [[10, 11, 12, 13], [10, 11, 12, 13]]);
    }

    /// An offer would make a full neighbour drop another record.
    #[test]
    fn a_full_neighbor_gets_new_records_but_no_repair() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1, Says::Full);
        for _ in 0..REVOKE_FLOOD_BUDGET {
            assert_eq!(carried(&mut a), [9]);
        }
        assert_eq!(carried(&mut a), []);
    }

    /// Otherwise a captured member could have the whole set sent as often as it
    /// likes.
    #[test]
    fn switching_between_agreeing_and_not_does_not_restart_the_waits() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1, Says::Same);
        let mut sent = 0;
        for i in 0..100u32 {
            at(&mut a, 100 + u64::from(i) * 2);
            let what = if i % 2 == 0 {
                Says::Nothing
            } else {
                Says::Same
            };
            says(&mut a, 3, 0, i + 2, what);
            sent += carried(&mut a).len();
        }
        // At 0, 20, 40, 60, 80, 100, 120 and 160 s of the 200.
        assert_eq!(sent, 8);
    }

    #[test]
    fn an_hour_of_agreement_restarts_the_waits() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1, Says::Same);
        says(&mut a, 3, 0, 2, Says::Nothing);
        assert_eq!(carried(&mut a), [9]);
        assert_eq!(carried(&mut a), []);
        let mut seqno = 2;
        for t in (110..=3720).step_by(10) {
            at(&mut a, t);
            seqno += 1;
            says(&mut a, 3, 0, seqno, Says::Same);
        }
        says(&mut a, 3, 0, seqno + 1, Says::Nothing);
        assert_eq!(carried(&mut a), [9]);
        at(&mut a, 3740);
        assert_eq!(carried(&mut a), [9], "the wait is one i_max again");
    }

    /// With more neighbours than rows, new records go out all 6 times, and a
    /// neighbour that differs takes the row of one that agrees.
    #[test]
    fn a_full_table_repeats_new_records_and_still_repairs() {
        let mut a = node::<2, 4>();
        for n in [3, 4, 5] {
            says(&mut a, n, 0, 1, Says::Same);
        }
        learns(&mut a, 9);
        for n in [3, 4, 5] {
            says(&mut a, n, 0, 2, Says::Same);
        }
        for _ in 0..REVOKE_FLOOD_BUDGET {
            assert_eq!(carried(&mut a), [9], "nobody knows about node 5");
        }
        assert_eq!(carried(&mut a), []);
        says(&mut a, 5, 0, 3, Says::Nothing);
        assert_eq!(carried(&mut a), [9]);
    }

    /// A recorded OGM must not end a repair.
    #[test]
    fn an_ogm_no_newer_than_the_last_cannot_say_that_it_agrees() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 5, Says::Nothing);
        for seqno in [5, 4] {
            says(&mut a, 3, 0, seqno, Says::Same);
            assert_eq!(carried(&mut a), [9], "number {seqno} after 5");
        }
        says(&mut a, 3, 0, 6, Says::Same);
        assert_eq!(carried(&mut a), []);
    }

    /// A restarted neighbour counts from 1 again. Someone who replays one of
    /// its earlier OGMs, with a high number and a hash that agrees, must not
    /// make this node deaf to the real ones.
    #[test]
    fn a_neighbor_that_restarted_without_its_list_is_repaired_at_once() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1000, Says::Same);
        assert_eq!(carried(&mut a), []);
        says(&mut a, 3, 0, 1, Says::Nothing);
        assert_eq!(carried(&mut a), [9]);
    }

    /// The same with an earlier OGM that said its list was full: the restarted
    /// neighbour's own OGMs say that there is room.
    #[test]
    fn a_neighbor_that_restarted_after_a_full_list_is_repaired_at_once() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1000, Says::Same);
        says(&mut a, 3, 0, 1001, Says::Full);
        assert_eq!(carried(&mut a), [], "setup: it has no room");
        says(&mut a, 3, 0, 1, Says::Nothing);
        assert_eq!(carried(&mut a), [9]);
    }

    /// A recorded OGM must not keep a repair from starting either.
    #[test]
    fn an_ogm_no_newer_than_the_last_cannot_say_that_the_list_is_full() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 5, Says::Same);
        says(&mut a, 3, 0, 6, Says::Nothing);
        says(&mut a, 3, 0, 4, Says::Full);
        assert_eq!(carried(&mut a), [9]);
    }

    /// An outsider can replay an OGM recorded before the revocation, with its
    /// signer's address as the link source. That gives the signer a row that
    /// differs, and a new one each time the last runs out.
    #[test]
    fn replayed_ogms_cannot_make_a_node_repeat_its_list_without_end() {
        const SECS: u64 = 1800;
        let mut a = node::<8, 8>();
        for n in 10..14 {
            learns(&mut a, n);
        }
        says(&mut a, 3, 0, 1, Says::Same);
        assert_eq!(carried(&mut a), [], "nothing is new");
        let recorded: Vec<_> = (4..9).map(|n| (mac(n), bare_ogm(mac(n), 7))).collect();
        let mut ogms = 0u64;
        for (i, t) in (100..100 + SECS).step_by(10).enumerate() {
            at(&mut a, t);
            let (src, (ogm, len)) = &recorded[i % recorded.len()];
            a.note_neighbor_hash(*src, 0, Duration::from_secs(I_MAX), &ogm[..*len]);
            if i % 2 == 0 {
                ogms += u64::from(!carried(&mut a).is_empty());
            }
        }
        // Without a limit, all 90 it sends here.
        let share = SECS / I_MAX / u64::from(REPAIR_SHARE);
        assert!(ogms <= u64::from(REPAIR_BURST) + share + 1, "{ogms} OGMs");
        assert!(ogms > share / 2, "setup: the replays do start repairs");
    }

    /// As many recordings as the table has rows take all of them, so a neighbour
    /// on another link gets none. Its link still repairs it, a frame at a time,
    /// and within the limit.
    #[test]
    fn replayed_ogms_that_fill_the_table_do_not_stop_a_repair_on_another_link() {
        let mut a = node::<2, 4>();
        learns(&mut a, 9);
        learns(&mut a, 10);
        says(&mut a, 5, 1, 1, Says::Same);
        for n in [3, 4] {
            says(&mut a, n, 0, 7, Says::Nothing);
        }
        let mut sent = Vec::new();
        for n in 1..=40 {
            at(&mut a, 100 + u64::from(n));
            for n in [3, 4] {
                says(&mut a, n, 0, 7, Says::Nothing);
            }
            says(&mut a, 6, 1, n, Says::Nothing);
            sent.push(carried_in(&mut a, 1, 1));
        }
        assert_eq!(sent[..2], [[9], [10]]);
        let ogms = sent.iter().filter(|records| !records.is_empty()).count();
        assert!(ogms <= REPAIR_BURST as usize + 2, "{ogms} OGMs");
    }

    /// A neighbour without a row that has no room is not sent the set either.
    #[test]
    fn a_full_neighbor_without_a_row_is_not_repaired() {
        let mut a = node::<2, 4>();
        learns(&mut a, 9);
        says(&mut a, 5, 1, 1, Says::Same);
        for n in [3, 4] {
            says(&mut a, n, 0, 7, Says::Nothing);
        }
        says(&mut a, 6, 1, 1, Says::Full);
        for _ in 0..REVOKE_FLOOD_BUDGET {
            carried_in(&mut a, 1, 2);
        }
        assert_eq!(carried_in(&mut a, 1, 2), []);
    }

    /// Records leave the list when they expire, and an offer remembers how far
    /// it got by position.
    #[test]
    fn an_offer_goes_on_when_the_list_shrinks_under_it() {
        let mut a = node::<4, 8>();
        for n in 10..14 {
            assert!(a.ingest_revocation(&authority().revoke(mac(n), 50, 450)));
        }
        for n in [14, 15] {
            learns(&mut a, n);
        }
        says(&mut a, 4, 0, 1, Says::Same);
        says(&mut a, 3, 0, 1, Says::Nothing);
        let sent: Vec<_> = (0..4).flat_map(|_| carried_in(&mut a, 0, 1)).collect();
        assert_eq!(sent, [10, 11, 12, 13]);

        at(&mut a, 190);
        says(&mut a, 3, 0, 2, Says::Nothing);
        at(&mut a, 280);
        says(&mut a, 3, 0, 3, Says::Nothing);
        at(&mut a, 370);
        says(&mut a, 3, 0, 4, Says::Nothing);
        at(&mut a, 450);
        says(&mut a, 3, 0, 5, Says::Nothing);
        let sent: Vec<_> = (0..4).flat_map(|_| carried_in(&mut a, 0, 1)).collect();
        assert_eq!(sent, [14, 15]);
    }

    /// The links nobody is on never send a record, so its sends there say
    /// nothing about whether it has spread.
    #[test]
    fn a_full_list_forgets_a_record_that_has_spread_before_a_new_one() {
        let mut a = node::<4, 2>();
        learns(&mut a, 9);
        learns(&mut a, 10);
        says(&mut a, 3, 0, 1, Says::Same);
        learns(&mut a, 11);
        learns(&mut a, 12);
        let mut held: Vec<_> = a.revocations().map(|r| r.node_mac).collect();
        held.sort_unstable();
        let mut fresh = [mac(11).0, mac(12).0];
        fresh.sort_unstable();
        assert_eq!(held, fresh);
    }

    /// The hash in a relayed OGM is not a direct neighbour's.
    #[test]
    fn a_relayed_ogm_gives_its_originator_no_row() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        let (ogm, len) = bare_ogm(mac(3), 1);
        a.note_neighbor_hash(mac(4), 0, Duration::from_secs(I_MAX), &ogm[..len]);
        assert_eq!(carried(&mut a), []);
    }

    /// It has to hear the record to stop sending, and cannot say that it has: a
    /// revoked node's OGMs are refused. Nobody waits for it past the 6 sends.
    #[test]
    fn the_revoked_node_is_sent_its_own_revocation_but_not_repaired() {
        let mut a = node::<4, 4>();
        says(&mut a, 9, 0, 1, Says::Same);
        says(&mut a, 3, 0, 1, Says::Same);
        says(&mut a, 4, 1, 1, Says::Same);
        learns(&mut a, 9);
        says(&mut a, 3, 0, 2, Says::Same);
        says(&mut a, 4, 1, 2, Says::Same);
        for _ in 0..REVOKE_FLOOD_BUDGET {
            assert_eq!(carried_in(&mut a, 1, 2), [], "it is not on this link");
            assert_eq!(carried(&mut a), [9]);
        }
        assert_eq!(carried(&mut a), []);
    }

    /// The largest OGM that fits a BLE frame: 270 B less the link header.
    const BLE_ROOM: usize = 256;

    /// Emit `a`'s next OGM on link 0 into `room` bytes. Returns whether it
    /// carried the full certificate, and how many records.
    fn emitted(a: &mut OgmAuth<4, 4, 2, 2>, room: usize, lazy: bool) -> (bool, usize) {
        let (mut buf, len) = bare_ogm(mac(2), 1);
        let len = if lazy {
            a.augment_ogm_lazy(0, &mut buf[..room], len)
        } else {
            a.augment_ogm(0, &mut buf[..room], len)
        };
        let tail = &buf[OGM_HDR..len.expect("augment")];
        let full = find_tvlv(tail, TvlvType::Cert).is_some();
        assert_ne!(full, find_tvlv(tail, TvlvType::CertFp).is_some());
        (full, iter_tvlv(tail, TvlvType::Revoke).count())
    }

    /// A BLE frame has no room for a record beside a full certificate, so the
    /// record used to never cross such a link. Every second OGM still carries
    /// the certificate, for a node that does not hold it.
    #[test]
    fn a_record_that_does_not_fit_beside_the_certificate_goes_with_its_fingerprint() {
        let mut a = node::<4, 4>();
        says(&mut a, 3, 0, 1, Says::Same);
        assert_eq!(emitted(&mut a, BLE_ROOM, false), (true, 0));

        learns(&mut a, 9);
        assert_eq!(emitted(&mut a, BLE_ROOM, false), (false, 1));
        assert_eq!(emitted(&mut a, BLE_ROOM, false), (true, 0));
        assert_eq!(emitted(&mut a, BLE_ROOM, false), (false, 1));

        says(&mut a, 3, 0, 2, Says::Same);
        for _ in 0..3 {
            assert_eq!(emitted(&mut a, BLE_ROOM, false), (true, 0), "it has it");
        }
    }

    /// A repair needs the room as much as a new record does.
    #[test]
    fn a_repair_goes_with_the_fingerprint_too() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1, Says::Same);
        says(&mut a, 3, 0, 2, Says::Nothing);
        assert_eq!(emitted(&mut a, BLE_ROOM, false), (false, 1));
        assert_eq!(emitted(&mut a, BLE_ROOM, false), (true, 0));
        assert_eq!(emitted(&mut a, BLE_ROOM, false), (true, 0), "it waits");
    }

    /// The certificate stays when there is room for both.
    #[test]
    fn a_record_that_fits_beside_the_certificate_leaves_it_there() {
        let mut a = node::<4, 4>();
        says(&mut a, 3, 0, 1, Says::Same);
        learns(&mut a, 9);
        assert_eq!(emitted(&mut a, 512, false), (true, 1));
    }

    /// An announcement that gave way to a record is still owed.
    #[test]
    fn a_lazy_announcement_gives_way_to_a_record_and_stays_owed() {
        let mut a = node::<4, 4>();
        says(&mut a, 3, 0, 1, Says::Same);
        learns(&mut a, 9);
        let full: Vec<_> = (0..8).map(|_| emitted(&mut a, BLE_ROOM, true)).collect();
        let certs = full.iter().filter(|(full, _)| *full).count();
        assert_eq!(certs, usize::from(CERT_ANNOUNCE_COUNT), "{full:?}");
        assert_eq!(full[0], (false, 1), "the record goes first");
    }

    /// How many neighbours `a` reports as differing at second `now`.
    fn differing(a: &OgmAuth<4, 4, 2, 2>, now: u64) -> usize {
        a.revocation_mismatch_neighbors(Duration::from_secs(now))
    }

    /// A neighbour that takes a few seconds to catch up is no news. One that
    /// still differs after ten minutes is.
    #[test]
    fn a_neighbor_that_differs_for_ten_minutes_is_reported_until_it_agrees() {
        let mut a = node::<4, 4>();
        says(&mut a, 3, 0, 1, Says::Same);
        learns(&mut a, 9);
        let mut seqno = 1;
        for t in (110..=700).step_by(10) {
            assert_eq!(differing(&a, t - 1), 0, "at {t} s");
            at(&mut a, t);
            seqno += 1;
            says(&mut a, 3, 0, seqno, Says::Nothing);
        }
        assert_eq!(differing(&a, 700), 1);

        // Another revocation does not make its silence about the first newer.
        learns(&mut a, 10);
        assert_eq!(differing(&a, 700), 1);

        says(&mut a, 3, 0, seqno + 1, Says::Same);
        assert_eq!(differing(&a, 700), 0);
    }

    /// Counted once, though it has a row for each link, and not once it is gone.
    #[test]
    fn a_differing_neighbor_on_two_links_counts_once_while_it_is_heard() {
        let mut a = node::<4, 4>();
        learns(&mut a, 9);
        for (seqno, t) in (1..).zip((100..=700).step_by(10)) {
            at(&mut a, t);
            for iface in 0..2 {
                says(&mut a, 3, iface, seqno, Says::Nothing);
            }
        }
        assert_eq!(differing(&a, 700), 1);
        assert_eq!(differing(&a, 700 + 6 * I_MAX), 0, "silent since");
    }

    /// The first sends of a new record are no repair.
    #[test]
    fn only_whole_repairs_are_counted() {
        let mut a = node::<4, 4>();
        for n in [9, 10] {
            learns(&mut a, n);
        }
        says(&mut a, 3, 0, 1, Says::Full);
        for _ in 0..REVOKE_FLOOD_BUDGET {
            assert_eq!(carried(&mut a).len(), 2);
        }
        assert_eq!(a.revocation_repairs(), 0);

        says(&mut a, 3, 0, 2, Says::Nothing);
        assert_eq!(carried_in(&mut a, 0, 1).len(), 1);
        assert_eq!(a.revocation_repairs(), 0, "half of it");
        // The next OGM is the certificate's turn.
        while a.revocation_repairs() == 0 {
            carried_in(&mut a, 0, 1);
        }
        assert_eq!(a.revocation_repairs(), 1);
        assert_eq!(carried(&mut a), [], "it waits");
        assert_eq!(a.revocation_repairs(), 1);
    }

    /// The link repairs a neighbour the table has no row for, and that counts
    /// like any other repair.
    #[test]
    fn a_repair_for_a_neighbor_without_a_row_is_counted() {
        let mut a = node::<1, 4>();
        learns(&mut a, 9);
        says(&mut a, 3, 0, 1, Says::Nothing);
        for _ in 0..REVOKE_FLOOD_BUDGET {
            assert_eq!(carried(&mut a), [9]);
        }
        assert_eq!(carried(&mut a), [9], "the repair for the row");
        assert_eq!(a.revocation_repairs(), 1);
        assert_eq!(carried(&mut a), [], "nobody else lacks it");
        says(&mut a, 4, 0, 1, Says::Nothing);
        assert_eq!(carried(&mut a), [9]);
        assert_eq!(a.revocation_repairs(), 2);
    }

    /// A node with no revocations differs from a neighbour that has some, but
    /// has nothing to send it.
    #[test]
    fn a_node_with_nothing_to_send_counts_no_repair() {
        let mut a = node::<1, 4>();
        for (n, seqno) in [(3, 1), (4, 1), (4, 2)] {
            says(&mut a, n, 0, seqno, Says::Other);
            assert_eq!(carried(&mut a), []);
        }
        assert_eq!(a.revocation_repairs(), 0);
    }
}
