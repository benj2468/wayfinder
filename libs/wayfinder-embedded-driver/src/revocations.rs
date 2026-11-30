//! Keeping the router's revocation list across a board reset (design 03
//! §3.1, step 5 of §3.1.5).
//!
//! The router owns the list and does no I/O, and
//! [`RevocationLog`](wayfinder_driver_core::RevocationLog) is the shared core
//! that keeps a stored copy in step with it. This module is the board's half:
//! [`RevocationStore`], the hook [`Driver`](crate::Driver) calls on every pass
//! of both of its loops, and [`BoardRevocations`], the implementation a board
//! with a durable store sets.
//!
//! A board writes on its own loop. With a burst of
//! [`SAVE_BURST`](wayfinder_driver_core::SAVE_BURST) saves and then one per
//! [`SAVE_REFILL`](wayfinder_driver_core::SAVE_REFILL), a blocking flash write
//! there stalls the mesh for tens of milliseconds a handful of times a day.

use core::time::Duration;

use tracing::warn;
use wayfinder::router_ops::RouterOps;
use wayfinder::wayfinder_auth::decode_revocation_log;
use wayfinder_alarm::AlarmKind;
use wayfinder_alarm::Severity;
use wayfinder_alarm::Subject;
use wayfinder_alarm::alarm;
use wayfinder_alarm::clear;
use wayfinder_driver_core::RevocationLog;
use wayfinder_driver_core::RevocationLogError;
use wayfinder_driver_core::RevocationSync;
use wayfinder_storage::DurableStore;

/// Where a board keeps its revocation list, as [`Driver`](crate::Driver) sees
/// it.
///
/// Object-safe and generic over the router rather than the store, so a
/// `Driver` holds one as a `dyn` and gains no type parameter, and neither
/// [`run`](crate::Driver::run) nor
/// [`run_with_mgmt`](crate::Driver::run_with_mgmt) changes signature.
pub trait RevocationStore<R> {
    /// Bring the router's list and the stored one into step: offer the stored
    /// records to the router if it has not had them since it last gained auth
    /// state, then save the router's list if it changed and the write budget
    /// allows.
    ///
    /// The driver calls it on every pass of either loop, after it has advanced
    /// the router's auth clock and before it waits for anything. That is before
    /// the first frame is handled, and on the pass right after a `SetAuth`. It
    /// must be cheap when nothing changed, must not panic, and reports its own
    /// failures (there is no caller to hand them to).
    fn sync(&mut self, router: &mut R, now: Duration);
}

/// A [`RevocationStore`] over one [`DurableStore`].
///
/// `S` must be a store of its own, never the node record's (design 03 §3.1):
/// the two are written on different cadences, and an A/B store holds one
/// blob. `B` is a buffer big enough for the node's whole list
/// ([`revocation_log_len`](wayfinder::wayfinder_auth::revocation_log_len) of
/// its profile's `REVOKED`). See
/// [`RevocationLog`](wayfinder_driver_core::RevocationLog) for how many copies
/// of `B` it keeps.
///
/// It never stops a board from routing. A store it cannot use leaves the list
/// in memory only, and says so with `AlarmKind::RevocationNotDurable`.
pub struct BoardRevocations<S, B> {
    /// `None` when the store cannot be used: the list is then held only by the
    /// router.
    log: Option<RevocationLog<S, B>>,
    /// The last save failed. A sync that finds the list durable clears it.
    failed: bool,
    /// This boot started without the stored list (it did not decode), so
    /// records may be missing until they are heard again. Only a save clears
    /// it: an empty list that matches an emptied store says nothing about what
    /// was lost.
    lost: bool,
}

impl<S: DurableStore, B: AsRef<[u8]> + AsMut<[u8]> + Clone> BoardRevocations<S, B> {
    /// Read the stored list at bring-up, before the first frame. Never fails:
    ///
    /// - A store that cannot be read, or erased, leaves the list in memory for
    ///   this boot, with the alarm raised for as long as it runs.
    /// - A blob that does not decode is erased, and the board starts with an
    ///   empty list and the alarm raised (design 03 §3.1.3 and open decision
    ///   8: one bad page must not take a remote relay off the mesh, which is
    ///   what staying inert until re-enrolled would do). The alarm clears at
    ///   the first save.
    ///
    /// A host refuses to start in both cases instead; a board has nobody to
    /// read that refusal.
    pub fn load(mut store: S, mut buf: B) -> Self {
        let mut lost = false;
        let intact = match store.load(buf.as_mut()) {
            Ok(Some(len)) => buf
                .as_ref()
                .get(..len)
                .is_some_and(|blob| decode_revocation_log(blob).is_ok()),
            Ok(None) => true,
            Err(_) => return Self::in_memory("could not read the stored revocation list"),
        };
        if !intact {
            warn!("the stored revocation list does not decode; erasing it");
            if store.erase().is_err() {
                return Self::in_memory("could not erase an undecodable revocation list");
            }
            lost = true;
        }
        let Ok(log) = RevocationLog::load(store, buf) else {
            return Self::in_memory("could not load the stored revocation list");
        };
        let this = Self {
            log: Some(log),
            failed: false,
            lost,
        };
        if lost {
            raise();
        }
        this
    }

    /// A board whose store is unusable: the router's list is all there is.
    fn in_memory(why: &'static str) -> Self {
        warn!(why, "revocations will not survive a reset");
        raise();
        Self {
            log: None,
            failed: false,
            lost: true,
        }
    }

    /// Whether the list reaches the medium at all. `false` once the store has
    /// proved unusable at [`load`](Self::load); the board then runs on what
    /// the router holds.
    pub fn is_durable(&self) -> bool {
        self.log.is_some()
    }

    /// Raise or clear the alarm on what a sync found. Mirrors the host
    /// driver's `HostRevocations::report`.
    fn report<E>(&mut self, outcome: Result<RevocationSync, RevocationLogError<E>>) {
        match outcome {
            Ok(RevocationSync::Saved) => {
                let standing = self.failed || self.lost;
                self.failed = false;
                self.lost = false;
                if standing {
                    clear(AlarmKind::RevocationNotDurable, &Subject::None);
                }
            }
            Ok(RevocationSync::Unchanged) => {
                if self.failed {
                    self.failed = false;
                    if !self.lost {
                        clear(AlarmKind::RevocationNotDurable, &Subject::None);
                    }
                }
            }
            // Neither says anything new about the medium.
            Ok(RevocationSync::Deferred | RevocationSync::NoAuth) => {}
            // Bounded by the write budget, which a failed save spends too. No
            // error detail: a store error may carry the bytes it was given.
            Err(_) => {
                warn!("could not save the revocation list");
                self.failed = true;
                raise();
            }
        }
    }
}

/// Raise `RevocationNotDurable`. Coalesced by the alarm board, so raising it
/// again on each failure adds no row.
fn raise() {
    alarm!(
        Severity::Warning,
        AlarmKind::RevocationNotDurable,
        Subject::None,
        "revocations not saved; a reset would forget them"
    );
}

impl<R: RouterOps, S: DurableStore, B: AsRef<[u8]> + AsMut<[u8]> + Clone> RevocationStore<R>
    for BoardRevocations<S, B>
{
    fn sync(&mut self, router: &mut R, now: Duration) {
        let Some(log) = self.log.as_mut() else {
            return;
        };
        let outcome = log.sync(router, now);
        self.report(outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::vec::Vec;
    use wayfinder::CentralRouter;
    use wayfinder::auth::OgmAuth;
    use wayfinder::interfaces::frame::Mac;
    use wayfinder::wayfinder_auth::Clocked;
    use wayfinder::wayfinder_auth::decode_revocation_log;
    use wayfinder_alarm::AlarmKind;
    use wayfinder_alarm::SharedBoard;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Keypair;
    use wayfinder_auth::RevocationRecord;

    #[derive(Default)]
    struct Medium {
        blob: Option<Vec<u8>>,
        saves: usize,
        erases: usize,
        failing_writes: bool,
        failing_reads: bool,
    }

    /// A store whose medium outlives the driver, as flash outlives a reset.
    #[derive(Clone, Default)]
    struct MemStore(Rc<RefCell<Medium>>);

    impl MemStore {
        fn holding(blob: &[u8]) -> Self {
            let store = Self::default();
            store.0.borrow_mut().blob = Some(blob.to_vec());
            store
        }

        fn stored(&self) -> Vec<Mac> {
            self.0.borrow().blob.as_deref().map_or_else(Vec::new, |b| {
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
            if medium.failing_reads {
                return Err("read failed");
            }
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
            if medium.failing_writes {
                return Err("write failed");
            }
            medium.saves += 1;
            medium.blob = Some(data.to_vec());
            Ok(())
        }

        fn erase(&mut self) -> Result<(), Self::Error> {
            let mut medium = self.0.borrow_mut();
            if medium.failing_writes {
                return Err("erase failed");
            }
            medium.erases += 1;
            medium.blob = None;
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

    fn credential() -> OgmAuth {
        let kp = Keypair::from_seed(&[9; 32]);
        let cert = authority().issue_cert(me(), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut auth = OgmAuth::new(kp, cert, authority().trust_anchor());
        auth.set_time(NOW, Clocked::At(100));
        auth
    }

    fn member() -> CentralRouter {
        let mut router = CentralRouter::new(me());
        router.set_auth(credential());
        router
    }

    fn revoke(n: u8) -> RevocationRecord {
        authority().revoke(peer(n), 50, 500)
    }

    fn revocations(store: &MemStore) -> BoardRevocations<MemStore, Vec<u8>> {
        BoardRevocations::load(store.clone(), vec![0; 4096])
    }

    fn held(router: &CentralRouter) -> Vec<Mac> {
        router
            .auth()
            .into_iter()
            .flat_map(|a| a.revocations())
            .map(|r| Mac(r.node_mac))
            .collect()
    }

    /// Run `f` against a board of its own, and say whether it ends with the
    /// revocation alarm standing.
    fn alarmed_after(f: impl FnOnce()) -> bool {
        let board = Arc::new(SharedBoard::new());
        wayfinder_alarm::with_board(&board, f);
        board
            .snapshot()
            .alarms
            .iter()
            .any(|a| a.kind == AlarmKind::RevocationNotDurable)
    }

    /// The point of it: a board that resets still enforces what it heard.
    #[test]
    fn a_revocation_survives_a_reset() {
        let store = MemStore::default();
        let mut router = member();
        let mut before = revocations(&store);
        router.ingest_revocation(&revoke(1), NOW);
        before.sync(&mut router, NOW);
        assert_eq!(store.stored(), [peer(1)]);

        let mut rebooted = member();
        revocations(&store).sync(&mut rebooted, NOW);
        assert_eq!(held(&rebooted), [peer(1)]);
    }

    /// An unenrolled board has an empty list that says nothing about what is
    /// stored, so it keeps the stored list until it is enrolled, and is then
    /// given it.
    #[test]
    fn an_unenrolled_board_keeps_its_stored_list_until_enrolled() {
        let store = MemStore::default();
        let mut router = member();
        router.ingest_revocation(&revoke(1), NOW);
        revocations(&store).sync(&mut router, NOW);

        let mut rebooted = CentralRouter::new(me());
        let mut log = revocations(&store);
        log.sync(&mut rebooted, NOW);
        assert_eq!(store.stored(), [peer(1)], "nothing saved over it");

        rebooted.set_auth(credential());
        log.sync(&mut rebooted, NOW);
        assert_eq!(held(&rebooted), [peer(1)]);
    }

    /// A failed save is said out loud until a save succeeds.
    #[test]
    fn a_failed_save_alarms_until_a_save_succeeds() {
        let store = MemStore::default();
        let mut router = member();
        let mut log = revocations(&store);
        let board = Arc::new(SharedBoard::new());
        let alarmed = || {
            board
                .snapshot()
                .alarms
                .iter()
                .any(|a| a.kind == AlarmKind::RevocationNotDurable)
        };
        wayfinder_alarm::with_board(&board, || {
            log.sync(&mut router, NOW);
            store.0.borrow_mut().failing_writes = true;
            router.ingest_revocation(&revoke(1), NOW);
            log.sync(&mut router, NOW);
        });
        assert!(alarmed(), "a save that failed");

        store.0.borrow_mut().failing_writes = false;
        wayfinder_alarm::with_board(&board, || log.sync(&mut router, NOW));
        assert_eq!(store.stored(), [peer(1)]);
        assert!(!alarmed(), "cleared by the save that made the list durable");
    }

    /// A blob that does not decode is erased and the board starts with an
    /// empty list, rather than staying inert (design 03 §3.1.3, open decision
    /// 8). The alarm stays up: the records it held are gone until heard again.
    #[test]
    fn a_corrupt_blob_starts_empty_and_alarms() {
        let store = MemStore::holding(&[0xFF; 16]);
        let mut router = member();
        let alarmed = alarmed_after(|| {
            let mut log = revocations(&store);
            assert!(log.is_durable());
            log.sync(&mut router, NOW);
        });
        assert!(alarmed);
        assert!(held(&router).is_empty());
        assert_eq!(store.0.borrow().erases, 1, "the bad blob is not kept");

        router.ingest_revocation(&revoke(2), NOW);
        let mut log = revocations(&store);
        log.sync(&mut router, NOW);
        assert_eq!(store.stored(), [peer(2)], "the store is usable again");
    }

    /// A store that cannot even be read leaves the board routing on what the
    /// router holds, and alarming.
    #[test]
    fn an_unreadable_store_runs_in_memory_and_alarms() {
        let store = MemStore::default();
        store.0.borrow_mut().failing_reads = true;
        let mut router = member();
        let alarmed = alarmed_after(|| {
            let mut log = revocations(&store);
            assert!(!log.is_durable());
            router.ingest_revocation(&revoke(1), NOW);
            log.sync(&mut router, NOW);
        });
        assert!(alarmed);
        assert_eq!(held(&router), [peer(1)], "still enforced");
        assert_eq!(store.0.borrow().saves, 0);
    }
}
