//! A [`FirmwareSlot`] over a region of NOR flash, for the boards whose
//! staging slot is a plain range of their own flash.
//!
//! Both of design 31's first bootloaders stage that way: `embassy-boot`'s
//! `DFU` partition on the nRF52840, and the inactive `ota_N` partition on
//! the ESP32. What differs between them is only the handshake (arm, confirm,
//! read the state), so a board supplies a [`Handshake`] and this type does
//! the flash half once, host-tested, instead of once per board.
//!
//! The flash half is not just an offset. The [`Updater`](crate::Updater)
//! writes whatever chunk lengths the client sends, and the last chunk of an
//! image is whatever is left over, while a [`NorFlash`] takes only whole
//! words (`WRITE_SIZE`: 4 bytes on both boards) and the ESP32 reads only
//! whole words too. A word is also written once per erase: the nRF's NVMC
//! allows two writes and parts with flash ECC allow one, so a padded
//! word cannot be topped up by a second write later. A chunk that ends
//! mid-word therefore leaves its last bytes in RAM, completed by the next
//! chunk and flushed, padded, by [`FirmwareSlot::arm`]. Reads see them, so
//! the [`Updater`](crate::Updater)'s digest and its re-send check work on
//! what has been staged rather than on what has reached flash.

use embedded_storage::nor_flash::NorFlash;

use crate::FirmwareSlot;
use crate::RunningState;

/// The widest `WRITE_SIZE` or `READ_SIZE` a [`FlashSlot`] supports. Both
/// boards use 4; the STM32WL's flash, at 8, is the widest in this repo.
pub const MAX_WORD: usize = 16;

/// A board's bootloader handshake: everything a [`FirmwareSlot`] does that is
/// not reading, writing or erasing the staging region.
///
/// Each method borrows the flash the slot owns, because on both boards the
/// bootloader's own state (`embassy-boot`'s `STATE` page, the ESP32's
/// `otadata` partition) is in the same flash as the staging region, behind
/// the same driver.
pub trait Handshake<F> {
    /// What a failed handshake reports.
    type Error;

    /// Arm the bootloader to try the staged image on the next reset. Called
    /// only once every staged byte is in flash.
    fn arm(&mut self, flash: &mut F) -> Result<(), Self::Error>;

    /// Confirm the running image, ending probation.
    fn confirm(&mut self, flash: &mut F) -> Result<(), Self::Error>;

    /// Whether the running image is confirmed or on probation.
    fn running_state(&mut self, flash: &mut F) -> Result<RunningState, Self::Error>;
}

/// Why [`FlashSlot::new`] refused a region. Each is a wrong layout constant
/// in the board, found at bring-up rather than as a write into the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// The region holds no bytes.
    Empty,
    /// The region does not start on an erase page.
    BaseNotOnPage,
    /// The region is not a whole number of erase pages.
    CapacityNotWholePages,
    /// The region runs past the end of the flash.
    PastEndOfFlash,
    /// The flash's write or read word is wider than [`MAX_WORD`].
    WordTooWide,
}

/// What a [`FlashSlot`] operation reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashSlotError<F, H> {
    /// The flash driver failed.
    Flash(F),
    /// The board's [`Handshake`] failed.
    Handshake(H),
    /// The range is not inside the slot.
    OutOfRange,
    /// A write did not continue the staged bytes and did not start on a
    /// word. The [`Updater`](crate::Updater) never asks for one.
    Misaligned,
}

/// A [`FirmwareSlot`] over `capacity` bytes of `F` from `base`.
pub struct FlashSlot<F, H> {
    flash: F,
    handshake: H,
    base: u32,
    capacity: u32,
    /// The staged bytes of a word not yet written: `tail[..tail_len]` belong
    /// at slot offset `tail_at`, which is word-aligned. Empty when
    /// `tail_len` is 0.
    tail: [u8; MAX_WORD],
    tail_at: u32,
    tail_len: usize,
}

impl<F: NorFlash, H: Handshake<F>> FlashSlot<F, H> {
    /// A slot over `capacity` bytes of `flash` starting at `base`, both
    /// whole erase pages and inside the flash.
    pub fn new(flash: F, handshake: H, base: u32, capacity: u32) -> Result<Self, LayoutError> {
        let _ = (flash, handshake, base, capacity);
        todo!()
    }

    /// The flash and the handshake back, for a board that needs the flash
    /// for something else once updates are done with.
    pub fn release(self) -> (F, H) {
        (self.flash, self.handshake)
    }

    /// The handshake, for a test or a board that inspects it.
    pub fn handshake(&self) -> &H {
        &self.handshake
    }
}

impl<F: NorFlash, H: Handshake<F>> FirmwareSlot for FlashSlot<F, H> {
    type Error = FlashSlotError<F::Error, H::Error>;

    fn capacity(&self) -> u32 {
        self.capacity
    }

    fn erase_size(&self) -> u32 {
        todo!()
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error> {
        let _ = (offset, len);
        todo!()
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        let _ = (offset, bytes);
        todo!()
    }

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), Self::Error> {
        let _ = (offset, buf);
        todo!()
    }

    fn arm(&mut self) -> Result<(), Self::Error> {
        todo!()
    }

    fn confirm(&mut self) -> Result<(), Self::Error> {
        self.handshake
            .confirm(&mut self.flash)
            .map_err(FlashSlotError::Handshake)
    }

    fn running_state(&mut self) -> Result<RunningState, Self::Error> {
        self.handshake
            .running_state(&mut self.flash)
            .map_err(FlashSlotError::Handshake)
    }
}
