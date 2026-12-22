#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const OTHER_KEY: [u8; 32] = [8; 32];

    /// A store in memory, which can refuse to write.
    #[derive(Default)]
    struct MemStore {
        blob: Option<Vec<u8>>,
        broken: bool,
    }

    impl DurableStore for MemStore {
        type Error = std::io::Error;

        fn load(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> {
            let Some(blob) = &self.blob else {
                return Ok(None);
            };
            let Some(out) = out.get_mut(..blob.len()) else {
                return Err(std::io::Error::other("too long"));
            };
            out.copy_from_slice(blob);
            Ok(Some(blob.len()))
        }

        fn save(&mut self, data: &[u8]) -> std::io::Result<()> {
            if self.broken {
                return Err(std::io::Error::other("read-only"));
            }
            self.blob = Some(data.to_vec());
            Ok(())
        }

        fn erase(&mut self) -> std::io::Result<()> {
            self.blob = None;
            Ok(())
        }
    }

    fn holding(key: [u8; 32], epoch: u32) -> MemStore {
        MemStore {
            blob: Some([key.as_slice(), &epoch.to_be_bytes()].concat()),
            broken: false,
        }
    }

    fn no_rng() -> u32 {
        panic!("this start must not be random")
    }

    #[test]
    fn each_boot_gets_a_higher_epoch() {
        let mut store = MemStore::default();
        for expected in 1..=3 {
            let epoch = advance(&mut store, &KEY, expected == 1, no_rng).expect("epoch");
            assert_eq!(epoch, expected);
            assert_eq!(store.blob, holding(KEY, expected).blob, "already stored");
        }
    }

    /// Its file may have been lost, and an old epoch must not come round again.
    #[test]
    fn a_provisioned_identity_with_no_record_starts_at_random() {
        for (random, expected) in [(0, 1), (1 << 31, 1), (u32::MAX, (1 << 31) - 1), (99, 99)] {
            let mut store = MemStore::default();
            let epoch = advance(&mut store, &KEY, false, || random).expect("epoch");
            assert_eq!(epoch, expected, "from {random}");
            assert_eq!(store.blob, holding(KEY, expected).blob);
        }
    }

    /// The operator installed another identity. Nothing this store ever handed
    /// out may come round again, in case the old one comes back.
    #[test]
    fn a_new_identity_carries_on_above_the_old_ones_epochs() {
        for (random, expected) in [(5, 101), (5_000, 5_000)] {
            let mut store = holding(KEY, 100);
            let epoch = advance(&mut store, &OTHER_KEY, false, || random).expect("epoch");
            assert_eq!(epoch, expected);
            assert_eq!(store.blob, holding(OTHER_KEY, expected).blob);
        }
    }

    #[test]
    fn a_record_it_cannot_read_gives_no_epoch_and_is_left_alone() {
        for blob in [vec![], vec![0; 35], vec![0; 37], holding(KEY, 0).blob.unwrap()] {
            let mut store = MemStore {
                blob: Some(blob.clone()),
                broken: false,
            };
            assert!(advance(&mut store, &KEY, true, no_rng).is_err());
            assert_eq!(store.blob, Some(blob));
        }
    }

    #[test]
    fn an_epoch_that_was_not_stored_is_not_used() {
        for mut store in [MemStore::default(), holding(KEY, 4)] {
            store.broken = true;
            assert!(advance(&mut store, &KEY, true, no_rng).is_err());
        }
    }

    #[test]
    fn the_last_epoch_is_never_passed() {
        let mut store = holding(KEY, u32::MAX);
        assert!(advance(&mut store, &KEY, false, no_rng).is_err());
        assert_eq!(store.blob, holding(KEY, u32::MAX).blob);
    }

    #[test]
    fn the_epoch_survives_on_disk() {
        let path = std::env::temp_dir().join(format!("wayfinder-epoch-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        for expected in [1, 2] {
            let mut store = FileStore::new(&path);
            let epoch = advance(&mut store, &KEY, expected == 1, no_rng).expect("epoch");
            assert_eq!(epoch, expected);
        }
        std::fs::remove_file(&path).expect("written");
    }

    #[test]
    fn a_lost_record_raises_the_alarm() {
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        let path = std::env::temp_dir().join(format!("wayfinder-lost-{}", std::process::id()));
        std::fs::write(&path, b"not a record").expect("write");
        let mac = Mac([2, 0, 0, 0, 0, 1]);
        let epoch = wayfinder_alarm::with_board(&board, || next(&path, &KEY, false, mac));
        std::fs::remove_file(&path).expect("left alone");
        assert_eq!(epoch, None);
        let alarms = board.snapshot().alarms;
        assert_eq!(alarms.len(), 1);
        assert_eq!(alarms[0].kind, AlarmKind::DeliveryEpochLost);
    }
}
