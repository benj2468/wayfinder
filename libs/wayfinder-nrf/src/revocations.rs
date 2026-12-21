//! Where an nRF52840 board keeps its revocation list across a reset
//! (design 40).
//!
//! A board that forgets who was revoked admits them again after a power cut,
//! until the record reaches it a second time. The list has two erase pages of
//! its own, never the identity's (design 03 §3.1): the two are written on
//! different cadences, and an A/B store holds one blob.

use static_cell::StaticCell;
use tracing::error;
use wayfinder::wayfinder_auth::revocation_log_len;
use wayfinder_embedded_driver::BoardRevocations;
use wayfinder_storage::FlashStore;

use crate::flash::FlashPart;
use crate::flash::SharedFlash;

/// The encoded size of the longest list this board's profile holds.
const LOG_LEN: usize = match revocation_log_len(crate::nrf52840::REVOKED) {
    Some(len) => len,
    None => panic!("the profile's revoked list has no encoding"),
};

/// This board's stored revocation list, for
/// [`node::run`](crate::node::run) to hand to the driver.
pub type Revocations = BoardRevocations<FlashStore<FlashPart>, [u8; LOG_LEN]>;

/// Load the list from the A/B page pair at `store_base`, the flash offset of
/// `memory.x`'s `REVOCATION_STORE` region. Call once, at bring-up; a second
/// call panics (the cell is already taken).
///
/// The store sees only its own two pages, so nothing it does can reach the
/// identity store above it.
///
/// Never stops the board. `None` means the store could not be opened: the node
/// routes with its list in memory only, and `RevocationNotDurable` stands.
/// Every later failure is [`BoardRevocations`]' to report.
pub fn load(flash: &'static SharedFlash, store_base: u32) -> Option<&'static mut Revocations> {
    static REVOCATIONS: StaticCell<Revocations> = StaticCell::new();

    match FlashStore::new(crate::flash::store_pages(flash, store_base), 0) {
        Ok(store) => Some(REVOCATIONS.init_with(|| BoardRevocations::load(store, [0; LOG_LEN]))),
        Err(e) => {
            error!(
                ?e,
                "revocation store misconfigured; revocations will not survive a reset"
            );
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
