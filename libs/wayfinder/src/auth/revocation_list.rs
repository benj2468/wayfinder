//! The revocation list and the count that says it changed.
//!
//! A shell saves the list when the count moves, so a change that left the count
//! alone would be lost at the next restart. The storage is private to this
//! module, and every operation that changes a record bumps the count itself.

use heapless::Vec as HVec;
use interfaces::frame::Mac;
use wayfinder_auth::Clocked;
use wayfinder_auth::RevocationRecord;

use super::EXPIRY_MARGIN_SECS;
use super::MAX_REVOKE_PER_OGM;
use super::set_hash::Links;

/// One known revocation plus its remaining re-flood budget.  The signed record
/// is retained so this node can both *enforce* the revocation (drop the named
/// node's frames) and pass it on in its own OGMs.
#[derive(Debug, Clone, Copy)]
struct KnownRevocation {
    /// The mesh-root-signed record, verified before it was stored.
    record: RevocationRecord,
    /// The record's [`digest`](RevocationRecord::digest), hashed once.
    digest: u32,
    /// Per interface, the sends left while this record is new there; each
    /// counts down to 0.
    floods_left: [u8; crate::MAX_INTERFACES],
}

impl KnownRevocation {
    /// The most sends left on any of `links`. On an interface that nobody is
    /// on they are never spent, and say nothing.
    fn most_left(&self, links: &Links) -> u8 {
        let left = self.floods_left.iter().zip(links);
        left.filter(|(_, in_use)| **in_use)
            .map(|(left, _)| *left)
            .max()
            .unwrap_or(0)
    }

    /// Whether the record has sends left on `iface_idx`.
    fn is_new_on(&self, iface_idx: usize) -> bool {
        self.floods_left
            .get(iface_idx)
            .is_some_and(|&left| left > 0)
    }

    /// Whether the record still has more than [`EXPIRY_MARGIN_SECS`] to run by
    /// `wall`. Without a clock every record does, as nothing is pruned then
    /// either.
    fn is_live(&self, wall: Clocked) -> bool {
        match wall {
            Clocked::At(now) | Clocked::AtLeast(now) => {
                now < self
                    .record
                    .not_after
                    .get()
                    .saturating_sub(EXPIRY_MARGIN_SECS)
            }
            Clocked::Unknown => true,
        }
    }
}

/// At most `N` verified revocations, one per MAC.
///
/// The records must be verified by the caller: this type stores what it is
/// given.
pub(super) struct RevocationList<const N: usize> {
    /// The held records.
    entries: HVec<KnownRevocation, N>,
    /// Bumped whenever the set of records in `entries` changes.
    generation: u32,
}

impl<const N: usize> RevocationList<N> {
    /// An empty list.
    pub(super) const fn new() -> Self {
        Self {
            entries: HVec::new(),
            generation: 0,
        }
    }

    /// The change count. Compare for equality only: it wraps.
    pub(super) fn generation(&self) -> u32 {
        self.generation
    }

    /// Continue the count from `last`, the newest value an earlier list handed
    /// out, so no value is ever reused for a different list.
    pub(super) fn advance_generation_past(&mut self, last: u32) {
        self.generation = last.wrapping_add(1);
    }

    /// Every held record.
    pub(super) fn records(&self) -> impl Iterator<Item = &RevocationRecord> + '_ {
        self.entries.iter().map(|k| &k.record)
    }

    /// Every held record with its remaining flood budget: the most sends it has
    /// left on any of `links`.
    pub(super) fn entries<'a>(
        &'a self,
        links: &'a Links,
    ) -> impl Iterator<Item = (&'a RevocationRecord, u8)> + 'a {
        self.entries.iter().map(|k| (&k.record, k.most_left(links)))
    }

    /// The record held for `mac`.
    pub(super) fn get(&self, mac: Mac) -> Option<&RevocationRecord> {
        self.records().find(|r| r.node_mac == mac.0)
    }

    /// The XOR of the digests of the live records, those with more than
    /// [`EXPIRY_MARGIN_SECS`] to run by `wall`, or `None` if there are none.
    pub(super) fn live_digests(&self, wall: Clocked) -> Option<u32> {
        self.entries
            .iter()
            .filter(|k| k.is_live(wall))
            .map(|k| k.digest)
            .reduce(|a, b| a ^ b)
    }

    /// Whether the next record for a new MAC evicts one.
    pub(super) fn is_full(&self) -> bool {
        self.entries.is_full()
    }

    /// How many records are held.
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether any record has sends left on `iface_idx`.
    pub(super) fn has_new(&self, iface_idx: usize) -> bool {
        self.entries.iter().any(|k| k.is_new_on(iface_idx))
    }

    /// Every neighbour on `iface_idx` holds every record, so none is new there
    /// any more.
    pub(super) fn settle(&mut self, iface_idx: usize) {
        for known in &mut self.entries {
            if let Some(left) = known.floods_left.get_mut(iface_idx) {
                *left = 0;
            }
        }
    }

    /// Offer `attach` the records that are new on `iface_idx`, the least sent first, until it answers
    /// `false` for want of room or has taken [`MAX_REVOKE_PER_OGM`]. Each one it
    /// takes spends one of that record's sends there.
    pub(super) fn attach_new(
        &mut self,
        iface_idx: usize,
        mut attach: impl FnMut(&RevocationRecord) -> bool,
    ) {
        let mut taken = HVec::<usize, MAX_REVOKE_PER_OGM>::new();
        while !taken.is_full() {
            let next = self
                .entries
                .iter_mut()
                .enumerate()
                .filter(|(at, k)| k.is_new_on(iface_idx) && !taken.contains(at))
                // The first of equals, so a set larger than one OGM goes round.
                .min_by_key(|(_, k)| core::cmp::Reverse(k.floods_left.get(iface_idx).copied()));
            let Some((at, known)) = next else {
                return;
            };
            if !attach(&known.record) {
                return;
            }
            if let Some(left) = known.floods_left.get_mut(iface_idx) {
                *left -= 1;
            }
            let _ = taken.push(at);
        }
    }

    /// Offer `attach` the live records (see [`live_digests`](Self::live_digests))
    /// from index `from` on, whatever is left of their sends, with the same two
    /// limits as [`attach_new`](Self::attach_new).
    ///
    /// Returns the index to go on from; [`len`](Self::len) means the end.
    pub(super) fn attach_from(
        &self,
        from: usize,
        wall: Clocked,
        mut attach: impl FnMut(&RevocationRecord) -> bool,
    ) -> usize {
        let mut taken = 0;
        for (at, known) in self.entries.iter().enumerate().skip(from) {
            if !known.is_live(wall) {
                continue;
            }
            if taken == MAX_REVOKE_PER_OGM || !attach(&known.record) {
                return at;
            }
            taken += 1;
        }
        self.entries.len()
    }

    /// Store `record`, replacing the one held for the same MAC. It is new for
    /// `floods_left` sends on each interface.
    ///
    /// A full list evicts an entry to make room: an expired one (`not_after`
    /// at or before `now_unix`) if there is one, since passive expiry covers
    /// it, and otherwise the live one with the least flood budget left on the
    /// `links` in use, which has spread the furthest. With
    /// `N` *simultaneously live* revocations that drops a live one, a hard
    /// bound worth surfacing rather than hiding.
    pub(super) fn upsert(
        &mut self,
        record: RevocationRecord,
        floods_left: u8,
        now_unix: u64,
        links: &Links,
    ) {
        let known = KnownRevocation {
            digest: record.digest(),
            record,
            floods_left: [floods_left; crate::MAX_INTERFACES],
        };
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|k| k.record.node_mac == record.node_mac)
        {
            *slot = known;
        } else if self.entries.push(known).is_err() {
            tracing::debug!("auth: revocation set full; evicting an entry to admit a new purge");
            // `min_by_key` orders expired (`false`) before live, then by budget.
            let Some(slot) = self
                .entries
                .iter_mut()
                .min_by_key(|k| (k.record.not_after.get() > now_unix, k.most_left(links)))
            else {
                return;
            };
            // An expired record costs nothing: the certificate it revokes has
            // expired with it.
            if slot.record.not_after.get() > now_unix {
                report_forgotten(slot.record.node_mac);
            }
            *slot = known;
        }
        self.note_changed();
    }

    /// Drop every record whose `not_after` is at or before `now_unix`. Returns
    /// whether there was one, so the others have moved up.
    pub(super) fn prune_expired(&mut self, now_unix: u64) -> bool {
        let held = self.entries.len();
        self.entries.retain(|k| k.record.not_after.get() > now_unix);
        let pruned = self.entries.len() != held;
        if pruned {
            self.note_changed();
        }
        pruned
    }

    /// Record that the set of records changed.
    fn note_changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
}

/// Raise the alarm that a revocation still in force was forgotten.
///
/// Its own kind, and not `TableSaturation`: anyone in range can fill the
/// link-quality table, and would then hold the row this one has to be seen on.
/// One row for the node, so a run of these cannot fill the board.
#[cold]
#[inline(never)]
fn report_forgotten(mac: [u8; 6]) {
    wayfinder_alarm::alarm!(
        wayfinder_alarm::Severity::Critical,
        wayfinder_alarm::AlarmKind::RevocationForgotten,
        wayfinder_alarm::Subject::None,
        "node={}",
        wayfinder_alarm::NodeId::new(&mac)
    );
}

#[cfg(test)]
mod tests {
    //! The count moves inside every operation that changes the records.

    use super::*;
    use wayfinder_auth::Authority;

    /// Every link in use.
    const ALL: Links = [true; crate::MAX_INTERFACES];

    fn record(n: u8, not_before: u64, not_after: u64) -> RevocationRecord {
        Authority::from_seed(&[1; 32], 0xABCD).revoke(
            Mac([2, 0, 0, 0, 0, n]),
            not_before,
            not_after,
        )
    }

    fn macs<const N: usize>(list: &RevocationList<N>) -> std::vec::Vec<u8> {
        let mut macs: std::vec::Vec<u8> = list.records().map(|r| r.node_mac[5]).collect();
        macs.sort_unstable();
        macs
    }

    #[test]
    fn adding_a_record_moves_the_generation() {
        let mut list = RevocationList::<2>::new();
        let empty = list.generation();
        list.upsert(record(1, 10, 100), 3, 0, &ALL);
        assert_ne!(list.generation(), empty);
        assert_eq!(macs(&list), [1]);
    }

    #[test]
    fn replacing_a_macs_record_moves_the_generation() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 3, 0, &ALL);
        let held = list.generation();
        list.upsert(record(1, 20, 100), 3, 0, &ALL);
        assert_ne!(list.generation(), held);
        assert_eq!(macs(&list), [1]);
        assert_eq!(
            list.get(Mac([2, 0, 0, 0, 0, 1]))
                .map(|r| r.not_before.get()),
            Some(20)
        );
    }

    #[test]
    fn evicting_to_admit_a_record_moves_the_generation() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 3, 0, &ALL);
        list.upsert(record(2, 10, 100), 3, 0, &ALL);
        let full = list.generation();
        list.upsert(record(3, 10, 100), 3, 0, &ALL);
        assert_ne!(list.generation(), full);
        assert!(macs(&list).contains(&3));
        assert_eq!(macs(&list).len(), 2);
    }

    #[test]
    fn pruning_moves_the_generation_only_when_it_removes_something() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 3, 0, &ALL);
        list.upsert(record(2, 10, 200), 3, 0, &ALL);
        let held = list.generation();

        list.prune_expired(99);
        assert_eq!(list.generation(), held);

        list.prune_expired(100);
        assert_ne!(list.generation(), held);
        assert_eq!(macs(&list), [2]);
    }

    /// A flood budget is not stored, so spending it must not cause a save.
    #[test]
    fn spending_a_flood_budget_leaves_the_generation() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 3, 0, &ALL);
        let held = list.generation();

        list.attach_new(0, |_| true);

        assert_eq!(list.generation(), held);
        let only_0 = core::array::from_fn(|iface| iface == 0);
        assert_eq!(list.entries(&only_0).map(|(_, left)| left).next(), Some(2));
    }

    /// The new records an OGM with room for `room` carries.
    fn new_in<const N: usize>(list: &mut RevocationList<N>, room: usize) -> std::vec::Vec<u8> {
        let mut macs = std::vec::Vec::new();
        list.attach_new(0, |record| {
            let fits = macs.len() < room;
            if fits {
                macs.push(record.node_mac[5]);
            }
            fits
        });
        macs
    }

    /// With room for one, a set takes turns rather than sending the first
    /// record until its sends run out.
    #[test]
    fn the_least_sent_new_record_goes_first_until_all_are_spent() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 2, 0, &ALL);
        list.upsert(record(2, 10, 100), 2, 0, &ALL);
        let sent: std::vec::Vec<_> = (0..5).map(|_| new_in(&mut list, 1)).collect();
        assert_eq!(sent, [vec![1], vec![2], vec![1], vec![2], vec![]]);
        assert!(!list.has_new(0));
        assert!(list.has_new(1), "each interface has its own sends");
    }

    /// A refused record keeps its sends for an OGM with room.
    #[test]
    fn a_new_record_that_does_not_fit_is_still_new() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 1, 0, &ALL);
        assert_eq!(new_in(&mut list, 0), []);
        assert_eq!(new_in(&mut list, 1), [1]);
    }

    #[test]
    fn a_settled_list_has_nothing_new() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 6, 0, &ALL);
        list.settle(0);
        assert!(!list.has_new(0));
        assert!(list.has_new(1), "nobody there has agreed");
        assert_eq!(macs(&list), [1], "still held");
    }

    /// Attaching from an index goes on where the last OGM stopped, whether the
    /// per-OGM limit or the room stopped it, and skips a record about to expire.
    #[test]
    fn a_set_larger_than_one_ogm_is_attached_in_parts() {
        let mut list = RevocationList::<8>::new();
        for n in 1..=6 {
            let not_after = if n == 2 { 350 } else { 1000 };
            list.upsert(record(n, 10, not_after), 0, 0, &ALL);
        }
        let wall = Clocked::At(100);
        let mut sent = std::vec::Vec::new();
        let next = list.attach_from(0, wall, |r| {
            sent.push(r.node_mac[5]);
            true
        });
        assert_eq!((sent.as_slice(), next), ([1, 3, 4, 5].as_slice(), 5));
        assert_eq!(list.attach_from(next, wall, |_| false), 5, "no room");
        assert_eq!(list.attach_from(next, wall, |_| true), list.len());
    }

    #[test]
    fn advancing_past_a_count_never_repeats_it() {
        let mut list = RevocationList::<2>::new();
        list.advance_generation_past(7);
        assert_ne!(list.generation(), 7);
        list.advance_generation_past(u32::MAX);
        assert_ne!(list.generation(), u32::MAX);
    }
}
