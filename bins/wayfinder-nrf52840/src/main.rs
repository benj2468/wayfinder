//! nRF52840-DK (PCA10056) firmware: the wayfinder mesh router on bare metal,
//! over the chip's built-in IEEE 802.15.4 radio.
//!
//! Everything not specific to this board lives in [`wayfinder_nrf`]; this file
//! is the DK's pin map, flash layout and interrupt bindings. See
//! `libs/wayfinder-nrf/CLAUDE.md` for the hardware behaviour behind it.

#![no_std]
#![no_main]

use embassy_executor::Spawner;
use embassy_nrf::bind_interrupts;
use embassy_nrf::gpio::Level;
use embassy_nrf::gpio::Output;
use embassy_nrf::gpio::OutputDrive;
use embassy_nrf::peripherals;
use embassy_nrf::radio;
use embassy_nrf::radio::ieee802154::Radio;
use embassy_nrf::usb;
use embassy_nrf::usb::vbus_detect::HardwareVbusDetect;
use tracing::error;
use tracing::info;
use wayfinder_nrf::node::Stores;

// `DURABLE_STORE_BASE` and `REVOCATION_STORE_BASE`: two 4 KiB pages each at the
// top of flash, which `build.rs` reads from `memory.x`'s regions of those names.
include!(concat!(env!("OUT_DIR"), "/durable_store.rs"));

/// `ORIGIN(RAM)` from `memory.x`, and so the address the stack bottoms out at
/// under `flip-link`. **Must stay consistent with `memory.x`** — it cannot be
/// read back from a linker symbol, since `flip-link` rewrites the `MEMORY`
/// block (see `wayfinder_nrf::stack::paint`).
const RAM_ORIGIN: usize = 0x2000_0000;

/// This board's id in a firmware manifest (design 31 §3.2): "WF", then 1 for
/// the DK. A manifest for any other board is refused before a byte is staged.
const BOARD: wayfinder_nrf::fwslot::Board = wayfinder_nrf::fwslot::Board::new(0x5746_0001);

/// The anti-rollback floor this image runs at. Raised only when a release
/// fixes something an older image must not be allowed back to.
const SECURITY_VERSION: u32 = 0;

/// The firmware signing key's public half, as 64 hex digits, from the build
/// environment. Absent, the board serves no firmware updates: there is no
/// default key, so no image is accepted that nobody chose to trust.
const FIRMWARE_KEY: Option<&str> = option_env!("WAYFINDER_FIRMWARE_KEY");

// RADIO for the 802.15.4 link; USBD for the device stack carrying the
// management API and the CDC-NCM mesh interface; CLOCK_POWER for VBUS
// detection, which reads `POWER` directly now that no SoftDevice reserves it.
bind_interrupts!(struct Irqs {
    RADIO => radio::InterruptHandler<peripherals::RADIO>;
    USBD => usb::InterruptHandler<peripherals::USBD>;
    CLOCK_POWER => usb::vbus_detect::InterruptHandler;
});

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let p = wayfinder_nrf::init_platform(RAM_ORIGIN);
    let flash = wayfinder_nrf::flash::share(p.NVMC);
    let identity = wayfinder_nrf::identity::resolve(flash, p.RNG, DURABLE_STORE_BASE);
    let revocations = wayfinder_nrf::revocations::load(flash, REVOCATION_STORE_BASE);

    // Here and not in `wayfinder-nrf`: only this board's `memory.x` defines the
    // DFU and STATE symbols the partitions are read from.
    let firmware = match FIRMWARE_KEY.map(wayfinder_nrf::fwslot::signing_key_from_hex) {
        Some(Some(signing_key)) => wayfinder_nrf::fwslot::install(
            wayfinder_nrf::fwslot::Partitions::from_linkerfile_blocking(flash, flash),
            wayfinder_nrf::fwslot::FirmwareConfig {
                signing_key,
                board: BOARD,
                security_version: SECURITY_VERSION,
            },
            spawner,
        ),
        Some(None) => {
            error!("WAYFINDER_FIRMWARE_KEY is not 64 hex digits; firmware updates are off");
            None
        }
        None => {
            info!("built without WAYFINDER_FIRMWARE_KEY; firmware updates are off");
            None
        }
    };

    // LED1 (P0.13, active-low) lit = reached the run loop. Moved into the task
    // that actually lights it: `Output`'s `Drop` disconnects the pin, and `main`
    // returns as soon as the task is queued.
    let led = Output::new(p.P0_13, Level::High, OutputDrive::Standard);

    // `wayfinder_nrf::node::run` is spawned directly, not wrapped in a local
    // `#[task]` that awaits it: the wrapper would `memcpy` that ~62 KB future
    // through a stack buffer its poll frame then held for the life of the node,
    // which overflowed into the SoftDevice's RAM. See `run`'s docs.
    //
    // The closure is non-capturing and so coerces to the `fn` pointer
    // `UsbDriverFactory`; it exists to keep `Irqs` — and with it the linked
    // `USBD` interrupt handler — in this binary rather than in the library.
    let Ok(task) = wayfinder_nrf::node::run(
        Stores {
            identity,
            revocations,
        },
        Radio::new(p.RADIO, Irqs),
        p.USBD,
        |usbd| usb::Driver::new(usbd, Irqs, HardwareVbusDetect::new(Irqs)),
        spawner,
        led,
        firmware,
    ) else {
        // With no mesh task there is nothing to run, and continuing would leave
        // LED1 dark while the board sat idle looking booted.
        error!("failed to spawn node task; halting");
        loop {
            cortex_m::asm::wfe();
        }
    };
    info!("spawning node task");
    spawner.spawn(task);
}
