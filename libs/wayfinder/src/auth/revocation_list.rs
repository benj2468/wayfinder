//! The revocation list and the count that says it changed.
//!
//! A shell saves the list when the count moves, so a change that left the count
//! alone would be lost at the next restart. The storage is private to this
//! module, and every operation that changes a record bumps the count itself.

use heapless::Vec as HVec;
use interfaces::frame::Mac;
use wayfinder_auth::RevocationRecord;

/// One known revocation plus its remaining re-flood budget.  The signed record
/// is retained so this node can both *enforce* the revocation (drop the named
/// node's frames) and *re-advertise* it on its own OGMs until the budget is
/// spent.
#[derive(Debug, Clone, Copy)]
struct KnownRevocation {
    /// The mesh-root-signed record, verified before it was stored.
    record: RevocationRecord,
    /// Remaining OGM emissions that will carry this record; counts down to 0.
    floods_left: u8,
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

    /// Every held record with its remaining flood budget.
    pub(super) fn entries(&self) -> impl Iterator<Item = (&RevocationRecord, u8)> + '_ {
        self.entries.iter().map(|k| (&k.record, k.floods_left))
    }

    /// The record held for `mac`.
    pub(super) fn get(&self, mac: Mac) -> Option<&RevocationRecord> {
        self.records().find(|r| r.node_mac == mac.0)
    }

    /// Every held record with its flood budget open to spending. The record
    /// itself is shared, so this cannot change the set and leaves the count.
    pub(super) fn flood_budgets(
        &mut self,
    ) -> impl Iterator<Item = (&RevocationRecord, &mut u8)> + '_ {
        self.entries
            .iter_mut()
            .map(|k| (&k.record, &mut k.floods_left))
    }

    /// Store `record`, replacing the one held for the same MAC.
    ///
    /// A full list evicts an entry to make room: an expired one (`not_after`
    /// at or before `now_unix`) if there is one, since passive expiry covers
    /// it, and otherwise the live one with the least flood budget left. With
    /// `N` *simultaneously live* revocations that drops a live one, a hard
    /// bound worth surfacing rather than hiding.
    pub(super) fn upsert(&mut self, record: RevocationRecord, floods_left: u8, now_unix: u64) {
        let known = KnownRevocation {
            record,
            floods_left,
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
                .min_by_key(|k| (k.record.not_after.get() > now_unix, k.floods_left))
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

    /// Drop every record whose `not_after` is at or before `now_unix`.
    pub(super) fn prune_expired(&mut self, now_unix: u64) {
        let held = self.entries.len();
        self.entries.retain(|k| k.record.not_after.get() > now_unix);
        if self.entries.len() != held {
            self.note_changed();
        }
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
        list.upsert(record(1, 10, 100), 3, 0);
        assert_ne!(list.generation(), empty);
        assert_eq!(macs(&list), [1]);
    }

    #[test]
    fn replacing_a_macs_record_moves_the_generation() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 3, 0);
        let held = list.generation();
        list.upsert(record(1, 20, 100), 3, 0);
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
        list.upsert(record(1, 10, 100), 3, 0);
        list.upsert(record(2, 10, 100), 3, 0);
        let full = list.generation();
        list.upsert(record(3, 10, 100), 3, 0);
        assert_ne!(list.generation(), full);
        assert!(macs(&list).contains(&3));
        assert_eq!(macs(&list).len(), 2);
    }

    #[test]
    fn pruning_moves_the_generation_only_when_it_removes_something() {
        let mut list = RevocationList::<2>::new();
        list.upsert(record(1, 10, 100), 3, 0);
        list.upsert(record(2, 10, 200), 3, 0);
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
        list.upsert(record(1, 10, 100), 3, 0);
        let held = list.generation();

        for (_, floods_left) in list.flood_budgets() {
            *floods_left -= 1;
        }

        assert_eq!(list.generation(), held);
        assert_eq!(list.entries().map(|(_, left)| left).next(), Some(2));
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
