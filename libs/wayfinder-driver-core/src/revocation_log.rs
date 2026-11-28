//! [`RevocationLog`]: the stored copy of the router's revocation list
//! (design 03 §3.1.2 to §3.1.4).

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;
    use wayfinder::CentralRouter;
    use wayfinder::auth::OgmAuth;
    use wayfinder::interfaces::frame::Mac;
    use wayfinder::wayfinder_auth::Clocked;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Keypair;
    use wayfinder_auth::RevocationRecord;

    #[derive(Default)]
    struct Medium {
        blob: Option<std::vec::Vec<u8>>,
        saves: usize,
        failing: bool,
    }

    /// A store whose medium outlives the log, as flash outlives a reboot.
    #[derive(Clone, Default)]
    struct MemStore(Rc<RefCell<Medium>>);

    impl MemStore {
        fn saves(&self) -> usize {
            self.0.borrow().saves
        }

        fn stored(&self) -> std::vec::Vec<Mac> {
            self.0
                .borrow()
                .blob
                .as_deref()
                .map_or_else(Default::default, |b| {
                    decode_revocation_log(b)
                        .unwrap()
                        .iter()
                        .map(|r| Mac(r.node_mac))
                        .collect()
                })
        }
    }

    impl DurableStore for MemStore {
        type Error = &'static str;

        fn load(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
            let medium = self.0.borrow();
            let Some(blob) = medium.blob.as_ref() else {
                return Ok(None);
            };
            out.get_mut(..blob.len())
                .ok_or("too large")?
                .copy_from_slice(blob);
            Ok(Some(blob.len()))
        }

        fn save(&mut self, data: &[u8]) -> Result<(), Self::Error> {
            let mut medium = self.0.borrow_mut();
            if medium.failing {
                return Err("write failed");
            }
            medium.saves += 1;
            medium.blob = Some(data.to_vec());
            Ok(())
        }
    }

    const NOW: Duration = Duration::from_secs(100);

    fn peer(n: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, n])
    }

    fn authority() -> Authority {
        Authority::from_seed(&[1; 32], 0xABCD)
    }

    fn me() -> Mac {
        Keypair::from_seed(&[9; 32]).derived_mac()
    }

    fn credential(issued_at: u64) -> OgmAuth {
        let kp = Keypair::from_seed(&[9; 32]);
        let cert = authority().issue_cert(me(), kp.ed_pubkey(), kp.x_pubkey(), issued_at, 1000);
        let mut auth = OgmAuth::new(kp, cert, authority().trust_anchor());
        auth.set_time(NOW, Clocked::At(100));
        auth
    }

    fn member() -> CentralRouter {
        let mut router = CentralRouter::new(me());
        router.set_auth(credential(0));
        router
    }

    fn revoke(n: u8) -> RevocationRecord {
        authority().revoke(peer(n), 50, 500)
    }

    fn log(store: &MemStore) -> RevocationLog<MemStore, std::vec::Vec<u8>> {
        RevocationLog::load(store.clone(), vec![0; 4096]).unwrap()
    }

    fn held(router: &CentralRouter) -> std::vec::Vec<Mac> {
        router
            .auth()
            .into_iter()
            .flat_map(|a| a.revocations())
            .map(|r| Mac(r.node_mac))
            .collect()
    }

    /// The point of the log: a node that restarts still enforces what it heard.
    #[test]
    fn a_revocation_survives_a_restart() {
        let store = MemStore::default();
        let (mut router, mut before) = (member(), log(&store));
        router.ingest_revocation(&revoke(1), NOW);
        assert_eq!(before.sync(&mut router, NOW), Ok(RevocationSync::Saved));

        let mut rebooted = member();
        log(&store).sync(&mut rebooted, NOW).unwrap();
        assert_eq!(held(&rebooted), [peer(1)]);
    }

    /// A restore alone is not a change, so a reboot costs no erase cycle.
    #[test]
    fn restoring_the_stored_list_writes_nothing() {
        let store = MemStore::default();
        let mut router = member();
        router.ingest_revocation(&revoke(1), NOW);
        log(&store).sync(&mut router, NOW).unwrap();

        let mut rebooted = member();
        let mut after = log(&store);
        assert_eq!(
            after.sync(&mut rebooted, NOW),
            Ok(RevocationSync::Unchanged)
        );
        assert_eq!(store.saves(), 1);
    }

    /// A node that boots unenrolled has an empty list, which must not
    /// overwrite the stored one. Installing auth restores it.
    #[test]
    fn nothing_is_saved_until_auth_is_installed() {
        let store = MemStore::default();
        let mut router = member();
        router.ingest_revocation(&revoke(1), NOW);
        log(&store).sync(&mut router, NOW).unwrap();

        let mut unenrolled = CentralRouter::new(me());
        let mut after = log(&store);
        assert_eq!(after.sync(&mut unenrolled, NOW), Ok(RevocationSync::NoAuth));
        assert_eq!(store.stored(), [peer(1)]);

        unenrolled.set_auth(credential(0));
        after.sync(&mut unenrolled, NOW).unwrap();
        assert_eq!(held(&unenrolled), [peer(1)]);
    }

    /// The offer comes before the save, even when the router already holds a
    /// record of its own.
    #[test]
    fn stored_records_are_offered_before_the_list_is_saved() {
        let store = MemStore::default();
        let mut router = member();
        router.ingest_revocation(&revoke(1), NOW);
        log(&store).sync(&mut router, NOW).unwrap();

        let mut rebooted = member();
        rebooted.ingest_revocation(&revoke(2), NOW);
        log(&store).sync(&mut rebooted, NOW).unwrap();
        assert_eq!(store.stored().len(), 2);
        assert_eq!(held(&rebooted).len(), 2);
    }

    /// A node that is revoked goes inert and keeps what was saved; a
    /// re-admission gets it back.
    #[test]
    fn a_re_admitted_node_gets_its_list_back() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        router.ingest_revocation(&revoke(1), NOW);
        log.sync(&mut router, NOW).unwrap();

        router.ingest_revocation(&authority().revoke(me(), 50, 500), NOW);
        assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::NoAuth));
        assert_eq!(store.stored(), [peer(1)]);

        router.set_auth(credential(60));
        log.sync(&mut router, NOW).unwrap();
        assert_eq!(held(&router), [peer(1)]);
        assert_eq!(store.stored(), [peer(1)]);
    }

    /// An expired record leaves the medium as well as the router.
    #[test]
    fn pruning_an_expired_record_is_saved() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        router.ingest_revocation(&revoke(1), NOW);
        log.sync(&mut router, NOW).unwrap();

        router.set_auth_time(NOW, Clocked::At(600));
        assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::Saved));
        assert!(store.stored().is_empty());
    }

    /// A failed write is reported, the router keeps enforcing, and the change
    /// is written once the store recovers.
    #[test]
    fn a_failed_save_is_surfaced_and_retried() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        store.0.borrow_mut().failing = true;
        router.ingest_revocation(&revoke(1), NOW);
        assert_eq!(
            log.sync(&mut router, NOW),
            Err(RevocationLogError::Store("write failed"))
        );
        assert_eq!(held(&router), [peer(1)]);

        store.0.borrow_mut().failing = false;
        assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::Saved));
        assert_eq!(store.stored(), [peer(1)]);
    }

    /// Failed writes spend the budget too, so a broken medium is not hammered.
    #[test]
    fn failed_saves_are_budgeted() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        store.0.borrow_mut().failing = true;
        router.ingest_revocation(&revoke(1), NOW);
        for _ in 0..SAVE_BURST {
            assert!(log.sync(&mut router, NOW).is_err());
        }
        assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::Deferred));
    }

    /// Design 03 §3.1.4: a burst of saves, then one per refill period, with the
    /// changes in between coalesced into it.
    #[test]
    fn saves_are_budgeted_against_flash_wear() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        for n in 0..SAVE_BURST {
            router.ingest_revocation(&revoke(n), NOW);
            assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::Saved));
        }
        router.ingest_revocation(&revoke(100), NOW);
        router.ingest_revocation(&revoke(101), NOW);
        let early = NOW + SAVE_REFILL - Duration::from_secs(1);
        assert_eq!(log.sync(&mut router, early), Ok(RevocationSync::Deferred));

        let due = NOW + SAVE_REFILL;
        assert_eq!(log.sync(&mut router, due), Ok(RevocationSync::Saved));
        assert_eq!(store.stored().len(), usize::from(SAVE_BURST) + 2);
        router.ingest_revocation(&revoke(102), due);
        assert_eq!(log.sync(&mut router, due), Ok(RevocationSync::Deferred));
    }

    /// Hearing a held record again changes nothing and writes nothing.
    #[test]
    fn a_replayed_record_writes_nothing() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        router.ingest_revocation(&revoke(1), NOW);
        log.sync(&mut router, NOW).unwrap();
        router.ingest_revocation(&revoke(1), NOW);
        assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::Unchanged));
        assert_eq!(store.saves(), 1);
    }

    /// A damaged blob is an error, never a shorter list.
    #[test]
    fn a_corrupt_blob_is_refused() {
        let store = MemStore::default();
        store.0.borrow_mut().blob = Some(vec![1, 0, 1]);
        let loaded = RevocationLog::load(store, vec![0u8; 4096]);
        assert!(matches!(loaded, Err(RevocationLogError::Corrupt(_))));
    }

    /// A list that does not fit the caller's buffer is a failure to report, not
    /// a truncated save.
    #[test]
    fn a_list_too_large_for_the_buffer_is_not_truncated() {
        let store = MemStore::default();
        let mut router = member();
        let mut log = RevocationLog::load(store.clone(), vec![0u8; 3]).unwrap();
        router.ingest_revocation(&revoke(1), NOW);
        assert_eq!(
            log.sync(&mut router, NOW),
            Err(RevocationLogError::Capacity)
        );
        assert_eq!(store.saves(), 0);
    }
}
