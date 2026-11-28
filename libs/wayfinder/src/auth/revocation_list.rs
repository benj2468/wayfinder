//! The revocation list and the count that says it changed.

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
