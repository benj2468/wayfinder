//! This node's revocation list, kept across a reset (design 40).
//!
//! A relay that forgets who was revoked admits them again after a power cut,
//! until the record reaches it a second time. `wayfinder_nrf::revocations` is
//! the same thing on the nRF boards.

use static_cell::StaticCell;
use tracing::error;
use wayfinder::wayfinder_auth::revocation_log_len;
use wayfinder_embedded_driver::BoardRevocations;
use wayfinder_storage::FlashStore;

use crate::flash::FlashPart;
use crate::flash::REVOCATION_STORE_BASE;
use crate::flash::SharedFlash;
use crate::flash::store_pages;

/// The encoded size of the longest list this board's profile holds.
const LOG_LEN: usize = match revocation_log_len(crate::wl55jc::REVOKED) {
    Some(len) => len,
    None => panic!("the profile's revoked list has no encoding"),
};

/// This board's stored revocation list, for `Driver::set_revocation_store`.
pub type Revocations = BoardRevocations<FlashStore<FlashPart>, [u8; LOG_LEN]>;

/// Load the list from `memory.x`'s `REVOCATION_STORE` region. Call once, at
/// bring-up; a second call panics (the cell is already taken).
///
/// Never stops the board: `None` means the store could not be opened, and the
/// node routes with its list in memory only. Every later failure is
/// [`BoardRevocations`]' to report.
#[inline(never)]
pub fn load(flash: &'static SharedFlash) -> Option<&'static mut Revocations> {
    static REVOCATIONS: StaticCell<Revocations> = StaticCell::new();

    match FlashStore::new(store_pages(flash, REVOCATION_STORE_BASE), 0) {
        Ok(store) => Some(REVOCATIONS.init_with(|| BoardRevocations::load(store, [0; LOG_LEN]))),
        Err(e) => {
            error!(
                ?e,
                "revocation store misconfigured; revocations will not survive a reset"
            );
            None
        }
    }
}
