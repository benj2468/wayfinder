//! The nRF52840-DK's bootloader: `embassy-boot`, and nothing of ours on top
//! (design 31 §3.1, "reuse, don't write").
//!
//! On every reset it reads the STATE page. If the application armed an update
//! (`FirmwareUpdater::mark_updated`), it swaps ACTIVE and DFU page by page,
//! power-fail-safely, before jumping; if the previous boot was a trial that
//! never confirmed itself (`mark_booted`), it swaps them back. Otherwise it
//! jumps straight to ACTIVE. The layout is design 31 §3.6's, read from the DK
//! application's `memory.x` by `build.rs`.
//!
//! This is the one piece of the node an update cannot replace, so it is kept to
//! what the swap needs. Two things it deliberately does not do yet:
//!
//! - **No watchdog.** Design 31 §3.7 starts the nRF `WDT` here so a hung trial
//!   image resets and reverts. The nRF's WDT cannot be stopped once started,
//!   and today's application feeds none, so starting one now would reset a
//!   healthy node every timeout. It goes in with the application's probation
//!   and feeding, as one change.
//! - **No logging.** It would need a probe to read and a transport to link,
//!   for code that runs for milliseconds per boot.
//!
//! **Flashing.** `just flash-nrf52840` writes this ELF and then the
//! application. Each download erases only the pages its image covers, so after
//! the first time the application can be reflashed alone (`cargo run --release`
//! in its crate), and neither download touches the durable store. A chip erase
//! (`just hil-fresh`) removes this too, so that recipe writes both again.
//!
//! **Bench only until probation lands** (design 31 §3.6): without the watchdog
//! a hung trial image is never reverted, and adding the watchdog later is a
//! probe reflash of this image.

#![no_std]
#![no_main]

use core::cell::RefCell;

use cortex_m_rt::entry;
use cortex_m_rt::exception;
use embassy_boot_nrf::BootLoader;
use embassy_boot_nrf::BootLoaderConfig;
use embassy_nrf::nvmc::Nvmc;
use embassy_sync::blocking_mutex::Mutex;

#[entry]
fn main() -> ! {
    // The default configuration runs on the internal HF oscillator, which the
    // swap needs nothing more than; the application starts the crystal itself.
    //
    // The handoff depends on this `init` agreeing with the application's
    // (`libs/wayfinder-nrf/src/lib.rs`): the same `embassy-nrf` version, the
    // same UICR-affecting features (neither `reset-pin-as-gpio` nor
    // `nfc-pins-as-gpio`) and the same LFCLK source. Otherwise one of the two
    // rewrites the UICR and resets, or the application reconfigures LFCLK
    // while the bootloader's is running. Change either side, change both.
    let p = embassy_nrf::init(Default::default());
    let flash = Mutex::new(RefCell::new(Nvmc::new(p.NVMC)));

    let config = BootLoaderConfig::from_linkerfile_blocking(&flash, &flash, &flash);
    // An offset into the flash device; the nRF's flash starts at 0, so it is
    // also ACTIVE's address, which is what `load` wants.
    let active = config.active.offset();
    let bootloader: BootLoader = BootLoader::prepare(config);

    // SAFETY: `active` is the start of the ACTIVE partition, the `FLASH`
    // region of the layout the application links its vector table into, and
    // `check` holds it to whole erase pages. `load` points VTOR
    // and the stack there and never returns.
    unsafe { bootloader.load(active) }
}

/// A fault in the bootloader resets the part. There is nothing to report it to
/// (no logging, see the module docs), and a transient flash error clears on
/// the next attempt; a swap interrupted by the reset resumes from the STATE
/// page, which is what makes it power-fail-safe.
#[exception]
unsafe fn HardFault(_frame: &cortex_m_rt::ExceptionFrame) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

/// An unexpected interrupt is a bug here: nothing enables one.
#[exception]
unsafe fn DefaultHandler(_irqn: i16) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

/// `BootLoader::prepare` panics on a flash or state error; see [`HardFault`]
/// for why that resets.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}
