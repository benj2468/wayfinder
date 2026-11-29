//! [`RevocationLog`]: the stored copy of the router's revocation list
//! (design 03 §3.1.2 to §3.1.4).
//!
//! The router owns the list and does no I/O. A shell owns one of these and
//! calls [`RevocationLog::sync`] from its loop, or [`RevocationLog::prepare`]
//! and [`RevocationLog::complete`] to write off the loop. Either way every
//! shell follows the same order: offer the stored records back first, save only
//! afterwards, and never save while the router has no auth state (an unenrolled
//! or inert node has an empty list that says nothing about what is stored).
//!
//! The store is not trusted: every record is re-verified against the trust
//! anchor when it is offered. Editing the medium cannot forge a revocation,
//! though it can remove one.

use core::time::Duration;

use tracing::debug;
use wayfinder::router_ops::OgmAuthOps;
use wayfinder::router_ops::RouterOps;
use wayfinder_auth::AuthError;
use wayfinder_auth::decode_revocation_log;
use wayfinder_auth::encode_revocation_log;
use wayfinder_storage::Codec;
use wayfinder_storage::DurableStore;
use wayfinder_storage::LoadError;
use wayfinder_storage::PersistError;
use wayfinder_storage::Persisted;

/// Saves that can be made back to back before the budget paces them.
pub const SAVE_BURST: u8 = 8;

/// How long it takes the budget to earn one more save: design 22's clock
/// checkpoint cadence.
pub const SAVE_REFILL: Duration = Duration::from_secs(6 * 60 * 60);

/// What one [`RevocationLog::sync`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationSync {
    /// The router has no auth state, so nothing was offered or saved.
    NoAuth,
    /// The stored list already matches the router's.
    Unchanged,
    /// The router's list was written to the store.
    Saved,
    /// The lists may differ, but the save budget is empty or a write is already
    /// out. A later call writes whatever the list is by then.
    Deferred,
}

/// What [`RevocationLog::prepare`] left for the shell to do.
pub enum RevocationStep<S, B> {
    /// Nothing to write.
    Idle(RevocationSync),
    /// Run [`RevocationWrite::write`] wherever blocking is acceptable, then
    /// hand the result to [`RevocationLog::complete`].
    Write(RevocationWrite<S, B>),
}

/// A save that has been encoded and not yet made. It owns the store, so there
/// is never a second one, and borrows neither the router nor the log, so it can
/// run on another thread with no lock held.
///
/// Dropping it, or what [`Self::write`] returns, without completing it loses
/// the store: the log then saves nothing more.
#[must_use = "the log has no store until this is written and completed"]
pub struct RevocationWrite<S, B> {
    stored: Persisted<Blob<B>, S, BlobCodec<B>>,
    next: Blob<B>,
    generation: u32,
}

impl<S: DurableStore, B: AsRef<[u8]> + AsMut<[u8]> + Clone> RevocationWrite<S, B> {
    /// Make the blocking write. A failure leaves the stored copy as it was.
    pub fn write(mut self) -> RevocationWritten<S, B> {
        let next = self.next;
        let ((), result) = self.stored.mutate(|stored| *stored = next);
        RevocationWritten {
            stored: self.stored,
            generation: self.generation,
            result: result.map_err(|e| match e {
                PersistError::Store(e) => RevocationLogError::Store(e),
                PersistError::Encode(e) => RevocationLogError::Corrupt(e),
            }),
        }
    }
}

/// The outcome of a [`RevocationWrite`], for [`RevocationLog::complete`].
#[must_use = "the log has no store until this is completed"]
pub struct RevocationWritten<S: DurableStore, B> {
    stored: Persisted<Blob<B>, S, BlobCodec<B>>,
    generation: u32,
    result: Result<(), RevocationLogError<S::Error>>,
}

/// Why the stored list could not be loaded or saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationLogError<E> {
    /// The store failed to read or write.
    Store(E),
    /// The stored blob does not decode. It is never read as a shorter list.
    Corrupt(AuthError),
    /// The list does not fit the buffer given to [`RevocationLog::load`].
    /// Nothing was written.
    Capacity,
}

/// An encoded list in a caller-supplied buffer, so that this crate needs no
/// allocator and each node sizes the buffer for its own capacity profile.
#[derive(Clone)]
struct Blob<B> {
    buf: B,
    len: usize,
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for Blob<B> {
    fn as_ref(&self) -> &[u8] {
        self.buf.as_ref().get(..self.len).unwrap_or_default()
    }
}

/// The identity codec, apart from refusing a blob that does not decode. Holds
/// a spare buffer for [`Codec::decode`] to copy into.
struct BlobCodec<B>(B);

impl<B: AsRef<[u8]> + AsMut<[u8]> + Clone> Codec<Blob<B>> for BlobCodec<B> {
    type Error = AuthError;
    type Encoded = Blob<B>;

    fn encode(&self, value: &Blob<B>) -> Result<Blob<B>, AuthError> {
        Ok(value.clone())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Blob<B>, AuthError> {
        decode_revocation_log(bytes)?;
        let mut buf = self.0.clone();
        buf.as_mut()
            .get_mut(..bytes.len())
            .ok_or(AuthError::Malformed)?
            .copy_from_slice(bytes);
        Ok(Blob {
            buf,
            len: bytes.len(),
        })
    }
}

/// The flash-wear budget: [`SAVE_BURST`] saves, one more every
/// [`SAVE_REFILL`]. Without it, replayed records can churn a full list at one
/// erase per frame.
struct SaveBudget {
    tokens: u8,
    refilled_at: Duration,
}

impl SaveBudget {
    fn available(&mut self, now: Duration) -> bool {
        while self.tokens < SAVE_BURST && now.saturating_sub(self.refilled_at) >= SAVE_REFILL {
            self.tokens += 1;
            self.refilled_at += SAVE_REFILL;
        }
        // A full budget banks no time towards the save after the next one.
        if self.tokens == SAVE_BURST {
            self.refilled_at = now;
        }
        self.tokens > 0
    }

    fn spend(&mut self) {
        self.tokens = self.tokens.saturating_sub(1);
    }
}

/// The router's revocation list as it is on the durable medium.
///
/// `S` is the store, `Option<_>` for a node that may have none. `B` is a buffer
/// big enough for the node's whole list
/// ([`revocation_log_len`](wayfinder_auth::revocation_log_len) of its
/// capacity), just under 3 KB for the default 32 records.
///
/// Budget memory for more than one `B`. Two `B`-sized copies are held for the
/// life of the log, [`Self::load`] has four alive at once, and a save makes
/// three more on top of the two held, and moves those two out of the log and
/// back. With an array `B`
/// these are in the log itself or on the stack, and a move may cost a further
/// copy, so a board must measure its stack rather than only add these up.
pub struct RevocationLog<S, B> {
    /// What is on the medium: a failed save rolls it back. `None` while a
    /// [`RevocationWrite`] has it.
    stored: Option<Persisted<Blob<B>, S, BlobCodec<B>>>,
    /// The stored records have not been given to the router yet.
    offer_due: bool,
    /// The router's revocation generation that `stored` was last matched to.
    saved_generation: Option<u32>,
    budget: SaveBudget,
}

impl<S: DurableStore, B: AsRef<[u8]> + AsMut<[u8]> + Clone> RevocationLog<S, B> {
    /// Read the stored list, before the first frame is handled. A store holding
    /// nothing is an empty list.
    ///
    /// Fails with [`RevocationLogError::Store`] if the store cannot be read
    /// (including a blob larger than `buf`), [`RevocationLogError::Corrupt`] if
    /// the blob does not decode, and [`RevocationLogError::Capacity`] if `buf`
    /// cannot hold even an empty list.
    pub fn load(store: S, buf: B) -> Result<Self, RevocationLogError<S::Error>> {
        let mut empty = Blob {
            buf: buf.clone(),
            len: 0,
        };
        empty.len =
            encode_revocation_log([], empty.buf.as_mut()).ok_or(RevocationLogError::Capacity)?;
        let mut read = buf.clone();
        let stored =
            Persisted::load(store, BlobCodec(buf), empty, read.as_mut()).map_err(|e| match e {
                LoadError::Store(e) => RevocationLogError::Store(e),
                LoadError::Decode(e) => RevocationLogError::Corrupt(e),
            })?;
        Ok(Self {
            stored: Some(stored),
            offer_due: true,
            saved_generation: None,
            budget: SaveBudget {
                tokens: SAVE_BURST,
                refilled_at: Duration::ZERO,
            },
        })
    }

    /// Bring the router and the medium into step, writing on the caller's
    /// thread: [`Self::prepare`], then the write, then [`Self::complete`]. Call
    /// it before the first frame, and again after anything that may have
    /// changed the list or installed auth; it is cheap when nothing did.
    ///
    /// An error means the router's list is **not** durable. The router keeps
    /// enforcing it, and a later call tries again within the budget. The caller
    /// must surface the error to an operator.
    pub fn sync<R: RouterOps>(
        &mut self,
        router: &mut R,
        now: Duration,
    ) -> Result<RevocationSync, RevocationLogError<S::Error>> {
        match self.prepare(router, now)? {
            RevocationStep::Idle(outcome) => Ok(outcome),
            RevocationStep::Write(write) => self.complete(write.write()),
        }
    }

    /// Everything about a sync that needs the router, and no I/O.
    ///
    /// First it offers the stored records to the router, if the router has not
    /// had them since it last gained auth state. Then, if the router's list has
    /// changed and the save budget allows, it encodes the list into a
    /// [`RevocationWrite`], which spends the budget whether or not the write
    /// later succeeds. While one is out, both the offer and any further save
    /// wait for it. `now` is the shell's monotonic clock.
    ///
    /// An error means the router's list cannot be saved, as for [`Self::sync`].
    pub fn prepare<R: RouterOps>(
        &mut self,
        router: &mut R,
        now: Duration,
    ) -> Result<RevocationStep<S, B>, RevocationLogError<S::Error>> {
        let idle = |outcome| Ok(RevocationStep::Idle(outcome));
        self.offer_due |= router.take_revocation_restore_needed();
        if self.offer_due
            && router.auth().is_some()
            && let Some(stored) = self.stored.as_ref()
        {
            // Validated by `load`, and only ever replaced by an encoding.
            let records = decode_revocation_log(stored.get().as_ref()).unwrap_or_default();
            let restored = router.restore_revocations(records, now);
            debug!(restored, stored = records.len(), "restored revocations");
            self.offer_due = false;
        }
        // Asked after the offer, which can leave the router without auth.
        let Some(auth) = router.auth() else {
            return idle(RevocationSync::NoAuth);
        };
        let Some(stored) = self.stored.as_ref() else {
            return idle(RevocationSync::Deferred);
        };
        let generation = auth.revocations_generation();
        if self.saved_generation == Some(generation) {
            return idle(RevocationSync::Unchanged);
        }
        if !self.budget.available(now) {
            return idle(RevocationSync::Deferred);
        }
        let mut next = stored.get().clone();
        let Some(len) = encode_revocation_log(auth.revocations(), next.buf.as_mut()) else {
            // Spent so that the caller is not told on every call.
            self.budget.spend();
            return Err(RevocationLogError::Capacity);
        };
        next.len = len;
        if next.as_ref() == stored.get().as_ref() {
            self.saved_generation = Some(generation);
            return idle(RevocationSync::Unchanged);
        }
        let Some(stored) = self.stored.take() else {
            return idle(RevocationSync::Deferred);
        };
        self.budget.spend();
        Ok(RevocationStep::Write(RevocationWrite {
            stored,
            next,
            generation,
        }))
    }

    /// Record how a write came out, and take the store back. Only here does a
    /// list count as saved.
    pub fn complete(
        &mut self,
        written: RevocationWritten<S, B>,
    ) -> Result<RevocationSync, RevocationLogError<S::Error>> {
        self.stored = Some(written.stored);
        written.result?;
        self.saved_generation = Some(written.generation);
        Ok(RevocationSync::Saved)
    }
}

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

        fn erase(&mut self) -> Result<(), Self::Error> {
            self.0.borrow_mut().blob = None;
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

    /// Idle time earns one save per period, but a budget that is already full
    /// banks nothing towards the save after the next one.
    #[test]
    fn the_budget_accrues_per_period_and_a_full_one_banks_no_time() {
        let mut budget = SaveBudget {
            tokens: 0,
            refilled_at: Duration::ZERO,
        };
        let idle = SAVE_REFILL * 3;
        for _ in 0..3 {
            assert!(budget.available(idle));
            budget.spend();
        }
        assert!(!budget.available(idle));

        // Long enough to fill it, and many periods more.
        let later = SAVE_REFILL * 100;
        for _ in 0..SAVE_BURST {
            assert!(budget.available(later));
            budget.spend();
        }
        let early = later + SAVE_REFILL - Duration::from_secs(1);
        assert!(!budget.available(early));
        assert!(budget.available(later + SAVE_REFILL));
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

    fn prepared(
        log: &mut RevocationLog<MemStore, std::vec::Vec<u8>>,
        router: &mut CentralRouter,
    ) -> RevocationWrite<MemStore, std::vec::Vec<u8>> {
        match log.prepare(router, NOW) {
            Ok(RevocationStep::Write(write)) => write,
            _ => panic!("a save was due"),
        }
    }

    /// A save split in two, for a shell that writes off its loop: nothing is
    /// durable until it is completed, and only one is out at a time.
    #[test]
    fn a_prepared_save_is_durable_only_once_completed() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        router.ingest_revocation(&revoke(1), NOW);
        let write = prepared(&mut log, &mut router);
        assert_eq!(store.saves(), 0);

        router.ingest_revocation(&revoke(2), NOW);
        assert!(matches!(
            log.prepare(&mut router, NOW),
            Ok(RevocationStep::Idle(RevocationSync::Deferred))
        ));

        assert_eq!(log.complete(write.write()), Ok(RevocationSync::Saved));
        assert_eq!(store.stored(), [peer(1)]);
        // The record that arrived meanwhile is still owed.
        assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::Saved));
        assert_eq!(store.stored().len(), 2);
    }

    #[test]
    fn a_failed_prepared_save_is_still_owed() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        router.ingest_revocation(&revoke(1), NOW);
        let write = prepared(&mut log, &mut router);
        store.0.borrow_mut().failing = true;
        assert_eq!(
            log.complete(write.write()),
            Err(RevocationLogError::Store("write failed"))
        );

        store.0.borrow_mut().failing = false;
        assert_eq!(log.sync(&mut router, NOW), Ok(RevocationSync::Saved));
        assert_eq!(store.stored(), [peer(1)]);
    }

    /// The stored records are with the writer while a save is out, so an offer
    /// that falls due then is made once it is back.
    #[test]
    fn an_offer_due_during_a_save_is_made_after_it() {
        let store = MemStore::default();
        let (mut router, mut log) = (member(), log(&store));
        router.ingest_revocation(&revoke(1), NOW);
        let write = prepared(&mut log, &mut router);

        router.ingest_revocation(&authority().revoke(me(), 50, 500), NOW);
        log.prepare(&mut router, NOW).ok().unwrap();
        router.set_auth(credential(60));
        log.prepare(&mut router, NOW).ok().unwrap();
        assert!(held(&router).is_empty());

        log.complete(write.write()).unwrap();
        log.sync(&mut router, NOW).unwrap();
        assert_eq!(held(&router), [peer(1)]);
        assert_eq!(store.stored(), [peer(1)]);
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
