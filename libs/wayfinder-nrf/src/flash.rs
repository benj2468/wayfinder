//! The one flash controller, shared.
//!
//! Four things write the nRF52840's flash: the durable identity store
//! ([`identity`](crate::identity)), the revocation list
//! ([`revocations`](crate::revocations)), and on a board with design 31's A/B layout
//! the DFU slot an update is staged into and the bootloader's STATE page
//! ([`fwslot`](crate::fwslot)). `Nvmc` is one peripheral, so it lives in a
//! blocking mutex and each of them gets a [`FlashPart`] over it. Each
//! operation takes the lock for itself and returns it, so none of them can
//! interleave a write with another's.

use core::cell::RefCell;

use embassy_embedded_hal::flash::partition::BlockingPartition;
use embassy_nrf::Peri;
use embassy_nrf::nvmc::Nvmc;
use embassy_nrf::peripherals::NVMC;
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use static_cell::StaticCell;

/// The flash controller behind its lock. `NoopRawMutex` because every user
/// runs on the one thread executor; nothing touches flash from an interrupt.
pub type SharedFlash = Mutex<NoopRawMutex, RefCell<Nvmc<'static>>>;

/// One user's view of [`SharedFlash`]: a region, addressed from its own start.
pub type FlashPart = BlockingPartition<'static, NoopRawMutex, Nvmc<'static>>;

/// The nRF52840's flash, all of it.
const FLASH_SIZE: u32 = 1024 * 1024;

/// The two erase pages a `FlashStore` ping-pongs between.
const STORE_SIZE: u32 = 2 * embassy_nrf::nvmc::PAGE_SIZE as u32;

/// Put `nvmc` behind its lock. Call once, at bring-up; a second call panics
/// (the cell is already taken), which is a bring-up bug, not a runtime one.
pub fn share(nvmc: Peri<'static, NVMC>) -> &'static SharedFlash {
    static FLASH: StaticCell<SharedFlash> = StaticCell::new();
    FLASH.init(Mutex::new(RefCell::new(Nvmc::new(nvmc))))
}

/// The whole of flash, addressed as the part does: for a user, like the
/// identity store, whose addresses come from `memory.x` as absolute ones.
pub fn whole(flash: &'static SharedFlash) -> FlashPart {
    BlockingPartition::new(flash, 0, FLASH_SIZE)
}

/// One `FlashStore`'s two pages at `base`, addressed from 0: an access outside
/// them is refused. `base` must be page-aligned, which the board's `build.rs`
/// checks of every store in `memory.x`; an unaligned one panics here.
pub fn store_pages(flash: &'static SharedFlash, base: u32) -> FlashPart {
    BlockingPartition::new(flash, base, STORE_SIZE)
}
