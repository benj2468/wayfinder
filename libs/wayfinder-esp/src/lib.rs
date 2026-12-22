//! Board support shared by the Espressif firmware crates: everything a
//! `bins/wayfinder-esp32*` board needs that does not depend on which part it
//! is.
//!
//! The ESP counterpart of `libs/wayfinder-nrf`, and with the same aim: a board
//! binary is then its pins, its partition table, its capacity profile and the
//! one or two peripherals that genuinely differ between parts — chiefly which
//! byte stream carries the management API (UART0 behind a USB bridge on the
//! original ESP32, the on-die USB-Serial-JTAG on the S3 and C6).
//!
//! What lives here:
//!
//! - [`flash`] — the one SPI flash behind a shared handle, for the stores and
//!   the firmware-update slot that write it.
//! - [`identity`] — the durable node identity: a seed minted from the TRNG,
//!   kept in the flash partition the board's `partitions.csv` declares.
//! - [`revocations`] — the stored revocation list, in a partition of its own.
//! - [`espnow`] — the mesh radio: Wi-Fi and ESP-NOW bring-up, and the glue
//!   between `esp-radio` and `libs/espnow-link`.
//! - [`link`] — the board's [`MeshLink`](link::MeshLink) enum.
//! - [`mgmt`] — the management API's serve loop, generic over any
//!   `embedded-io-async` stream.
//! - [`EspClock`] — the `embassy-time` [`Clock`] the driver paces on.
//!
//! **No chip `cfg` in this crate's code.** The chip feature is forwarded to the
//! Espressif crates and nothing else; see `Cargo.toml`. That is what lets one
//! board's clippy run stand for all of them.

#![no_std]

pub mod espnow;
pub mod flash;
pub mod identity;
pub mod link;
pub mod mgmt;
pub mod revocations;

use wayfinder_embedded_driver::Clock;

/// An `embassy-time`-backed [`Clock`] for the embedded driver.
///
/// Identical in shape to the nRF and STM32 boards': `embassy-time` is the one
/// timebase every board shares, so the driver's `select!` between a link
/// `recv` and the OGM deadline behaves the same everywhere. `esp-rtos`
/// supplies the time driver and the executor behind it, which the board must
/// have started before the driver first asks for the time.
pub struct EspClock;

impl Clock for EspClock {
    fn now(&self) -> core::time::Duration {
        core::time::Duration::from_micros(embassy_time::Instant::now().as_micros())
    }

    async fn sleep(&self, duration: core::time::Duration) {
        embassy_time::Timer::after(embassy_time::Duration::from_micros(
            duration.as_micros() as u64
        ))
        .await;
    }
}

/// Stop the node. For bring-up failures that no reboot would clear and that
/// leave nothing useful to run.
pub fn halt() -> ! {
    loop {
        // A bare spin rather than a wait-for-interrupt (`waiti` on Xtensa,
        // `wfi` on RISC-V): neither is safe to issue here without the
        // scheduler's cooperation, and this path runs before anything worth
        // powering down.
        core::hint::spin_loop();
    }
}
