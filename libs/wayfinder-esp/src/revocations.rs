//! Where an ESP board keeps its revocation list across a reset (design 40
//! §3.4).
//!
//! A board that forgets who was revoked admits them again after a power cut,
//! until the record reaches it a second time. The list has a flash partition of
//! its own, never the identity's (design 03 §3.1): the two are written on
//! different cadences, and an A/B store holds one blob.
//! `wayfinder_nrf::revocations` is the same thing on the nRF boards.

use static_cell::StaticCell;
use tracing::error;
use wayfinder::wayfinder_auth::revocation_log_len;
use wayfinder_embedded_driver::BoardRevocations;
use wayfinder_storage::FlashStore;

use crate::flash::BoardFlash;
use crate::flash::StorePart;

/// The partition `partitions.csv` declares for the list, by label.
const REVOCATION_PARTITION: &str = "wf_revoke";

/// The longest list any ESP board's profile holds. A board asserts its own
/// `REVOKED` against this: a longer one would not fit the buffer below.
pub const MAX_REVOKED: usize = 8;

/// The encoded size of a list that long.
const LOG_LEN: usize = match revocation_log_len(MAX_REVOKED) {
    Some(len) => len,
    None => panic!("a list of MAX_REVOKED records has no encoding"),
};

/// This board's stored revocation list, for `Driver::set_revocation_store`.
pub type Revocations = BoardRevocations<FlashStore<StorePart>, [u8; LOG_LEN]>;

/// Load the list from its partition. Call once, at bring-up; a second call
/// panics (the cell is already taken).
///
/// The store sees only its own two pages, so nothing it does can reach the
/// identity store below it.
///
/// Never stops the board. `None` means there is no usable partition, which is
/// what a part flashed with an older table looks like: the node routes with its
/// list in memory only, and `RevocationNotDurable` stands. Every later failure
/// is [`BoardRevocations`]' to report.
///
/// Out of line for the reason `identity::resolve` gives: the partition-table
/// buffer must not sit in the main task's poll frame.
#[inline(never)]
pub fn load(flash: BoardFlash) -> Option<&'static mut Revocations> {
    static REVOCATIONS: StaticCell<Revocations> = StaticCell::new();

    let store =
        flash
            .store_pages(REVOCATION_PARTITION)
            .and_then(|pages| match FlashStore::new(pages, 0) {
                Ok(store) => Some(store),
                Err(e) => {
                    error!(?e, "revocation store misconfigured");
                    None
                }
            });
    match store {
        Some(store) => Some(REVOCATIONS.init_with(|| BoardRevocations::load(store, [0; LOG_LEN]))),
        None => {
            wayfinder_alarm::alarm!(
                wayfinder_alarm::Severity::Warning,
                wayfinder_alarm::AlarmKind::RevocationNotDurable,
                wayfinder_alarm::Subject::None,
                "no revocation store; a reset would forget them"
            );
            None
        }
    }
}
