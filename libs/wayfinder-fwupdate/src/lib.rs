//! Firmware-update staging for a board, independent of its flash and its
//! bootloader (`docs/design/31-firmware-update.md` §3.4).
//!
//! An update is pushed over the management API as a detached, signed
//! [`FirmwareManifest`] and then the raw image in chunks. Everything about
//! that exchange that is not a flash driver lives here:
//!
//! - the manifest and the canonical bytes its signature covers
//!   ([`manifest`]);
//! - [`FirmwareSlot`], the contract a board implements over its own
//!   bootloader (`embassy-boot` on the nRF52840, ESP-IDF's OTA slots on the
//!   ESP32): stage, arm, confirm;
//! - [`FlashSlot`], the flash half of a [`FirmwareSlot`] whose staging slot
//!   is a range of the board's own NOR flash, which both of those are. A
//!   board adds only its bootloader [`Handshake`];
//! - `esp_ota::EspOtaHandshake` (feature `esp-ota`), the ESP32's
//!   [`Handshake`] over ESP-IDF's `otadata`, host-tested against
//!   `esp-bootloader-esp-idf`'s own code;
//! - [`ProbationLatch`], what a board's panic handler consults to reset
//!   rather than halt an image that is still on probation;
//! - [`Updater`], the state machine that owns every check: the signature, the
//!   board, the anti-rollback floor, the slot's capacity, the strict in-order
//!   offsets, the lazy erase and the digest at the end.
//!
//! The crate is `no_std`, and allocation-free without the `proto` feature
//! (whose `ManagedUpdater` builds wire messages and error strings). It is
//! host-tested against an
//! in-memory slot. A board's slot stays thin; its behaviour past the trait is
//! covered by the hardware-in-the-loop tests (design 31 §7).

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

#[cfg(any(test, feature = "esp-ota"))]
pub mod esp_ota;
pub mod flash;
pub mod manifest;
pub mod probation;
#[cfg(feature = "proto")]
pub mod proto;
pub mod slot;
pub mod updater;

pub use flash::FlashSlot;
pub use flash::FlashSlotError;
pub use flash::Handshake;
pub use flash::LayoutError;
pub use manifest::BoardId;
pub use manifest::BuildId;
pub use manifest::FirmwareManifest;
pub use manifest::MANIFEST_FORMAT;
pub use manifest::signing_key_from_hex;
pub use probation::FatalAction;
pub use probation::ProbationLatch;
pub use slot::FirmwareSlot;
pub use slot::RunningState;
pub use updater::Rejection;
pub use updater::RunningImage;
pub use updater::UpdateError;
pub use updater::Updater;

#[cfg(test)]
mod esp32_table_tests;
#[cfg(test)]
mod esp_ota_tests;
#[cfg(test)]
mod flash_tests;
#[cfg(test)]
mod probation_tests;
#[cfg(all(test, feature = "proto"))]
mod proto_tests;
#[cfg(test)]
mod tests;
