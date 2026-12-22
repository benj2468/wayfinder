//! The one flash controller, shared by the identity store
//! ([`identity`](crate::identity)) and the revocation list
//! ([`revocations`](crate::revocations)).
//!
//! Each gets a [`FlashPart`] over its own two pages, so neither can reach the
//! other's or the image. The arrangement is `wayfinder_nrf::flash`'s.

use core::cell::RefCell;

use embassy_embedded_hal::flash::partition::BlockingPartition;
use embassy_stm32::Peri;
use embassy_stm32::flash::Blocking;
use embassy_stm32::flash::Flash;
use embassy_stm32::flash::MAX_ERASE_SIZE;
use embassy_stm32::peripherals::FLASH;
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use static_cell::StaticCell;

// `DURABLE_STORE_BASE` and `REVOCATION_STORE_BASE`: two 2 KiB pages each at the
// top of the part's 256 KiB, which `build.rs` reads from `memory.x`'s regions
// of those names.
include!(concat!(env!("OUT_DIR"), "/durable_store.rs"));

/// The flash controller behind its lock. `NoopRawMutex` because every user
/// runs on the one thread executor; nothing touches flash from an interrupt.
pub type SharedFlash = Mutex<NoopRawMutex, RefCell<Flash<'static, Blocking>>>;

/// One store's view of [`SharedFlash`]: its own pages, addressed from 0.
pub type FlashPart = BlockingPartition<'static, NoopRawMutex, Flash<'static, Blocking>>;

/// The two erase pages a `FlashStore` ping-pongs between.
const STORE_SIZE: u32 = 2 * MAX_ERASE_SIZE as u32;

/// Put `flash` behind its lock. Call once, at bring-up; a second call panics
/// (the cell is already taken), which is a bring-up bug, not a runtime one.
pub fn share(flash: Peri<'static, FLASH>) -> &'static SharedFlash {
    static CELL: StaticCell<SharedFlash> = StaticCell::new();
    CELL.init(Mutex::new(RefCell::new(Flash::new_blocking(flash))))
}

/// The store's two pages at `base`, an offset from the start of flash. `base`
/// must be page-aligned, which `build.rs` checks of every store in `memory.x`;
/// an unaligned one panics here.
pub fn store_pages(flash: &'static SharedFlash, base: u32) -> FlashPart {
    BlockingPartition::new(flash, base, STORE_SIZE)
}
