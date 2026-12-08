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
//!
//! One path writes a word twice: a flash write that fails inside
//! [`FirmwareSlot::arm`] leaves the tail held, and the retried `Finish`
//! writes the same word again. See `FlashSlot::flush_tail`.

use embedded_storage::nor_flash::NorFlash;

use crate::FirmwareSlot;
use crate::RunningState;

/// What an erased NOR byte reads as, and so what a partial last word is
/// padded with: the bytes past the image stay as erased as they were.
const ERASED: u8 = 0xFF;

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
        if F::WRITE_SIZE > MAX_WORD || F::READ_SIZE > MAX_WORD {
            return Err(LayoutError::WordTooWide);
        }
        if capacity == 0 {
            return Err(LayoutError::Empty);
        }
        let page = u32::try_from(F::ERASE_SIZE).map_err(|_| LayoutError::PastEndOfFlash)?;
        if page == 0 || !base.is_multiple_of(page) {
            return Err(LayoutError::BaseNotOnPage);
        }
        if !capacity.is_multiple_of(page) {
            return Err(LayoutError::CapacityNotWholePages);
        }
        match base.checked_add(capacity) {
            Some(end) if end as usize <= flash.capacity() => {}
            _ => return Err(LayoutError::PastEndOfFlash),
        }
        Ok(Self {
            flash,
            handshake,
            base,
            capacity,
            tail: [ERASED; MAX_WORD],
            tail_at: 0,
            tail_len: 0,
        })
    }

    /// `offset..offset + len` if it lies inside the slot.
    fn span(&self, offset: u32, len: usize) -> Result<u32, FlashSlotError<F::Error, H::Error>> {
        u32::try_from(len)
            .ok()
            .and_then(|len| offset.checked_add(len))
            .filter(|&end| end <= self.capacity)
            .ok_or(FlashSlotError::OutOfRange)
    }

    fn drop_tail(&mut self) {
        self.tail_len = 0;
    }

    /// Read whole flash words covering `offset..offset + buf.len()` and keep
    /// the requested bytes.
    fn read_flash(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), F::Error> {
        // `READ_SIZE <= MAX_WORD`, checked in `new`.
        #[allow(clippy::cast_possible_truncation)]
        let word = F::READ_SIZE as u32;
        let mut at = offset;
        let mut done = 0;
        while done < buf.len() {
            let left = buf.len() - done;
            let skip = at % word;
            if skip == 0 && left >= F::READ_SIZE {
                let n = left - left % F::READ_SIZE;
                self.flash.read(self.base + at, &mut buf[done..done + n])?;
                done += n;
                // `n <= buf.len()`, which `span` bounded to the slot.
                #[allow(clippy::cast_possible_truncation)]
                let step = n as u32;
                at += step;
                continue;
            }
            let mut scratch = [0u8; MAX_WORD];
            self.flash
                .read(self.base + at - skip, &mut scratch[..F::READ_SIZE])?;
            let skip = skip as usize;
            let n = (F::READ_SIZE - skip).min(left);
            buf[done..done + n].copy_from_slice(&scratch[skip..skip + n]);
            done += n;
            #[allow(clippy::cast_possible_truncation)]
            let step = n as u32;
            at += step;
        }
        Ok(())
    }

    /// Write the partial word held in RAM, padded with the erased value.
    ///
    /// If the flash write fails, the tail stays held and the
    /// [`Updater`](crate::Updater) keeps the session, so a retried `Finish`
    /// writes the same word a second time without an erase between. The
    /// bits are the same, which the nRF's NVMC allows (two writes per
    /// erase); a part with flash ECC may not, and what that word then holds
    /// is up to the part. The `Updater` has no
    /// step back from `Finish` that would re-erase the page, so the way out
    /// is a reset or a new `Begin` with another manifest, which drops the
    /// tail and re-erases from offset 0.
    fn flush_tail(&mut self) -> Result<(), F::Error> {
        if self.tail_len == 0 {
            return Ok(());
        }
        self.tail[self.tail_len..F::WRITE_SIZE].fill(ERASED);
        self.flash
            .write(self.base + self.tail_at, &self.tail[..F::WRITE_SIZE])?;
        self.tail_len = 0;
        Ok(())
    }

    /// The flash and the handshake back, for a board that needs the flash
    /// for something else once updates are done with.
    pub fn release(self) -> (F, H) {
        (self.flash, self.handshake)
    }

    /// The handshake, for a board that inspects it.
    pub fn handshake(&self) -> &H {
        &self.handshake
    }

    /// The handshake, mutably.
    pub fn handshake_mut(&mut self) -> &mut H {
        &mut self.handshake
    }

    /// The flash, for a board that shares the driver with another store.
    /// Staged bytes of a word not yet complete are held in RAM until the
    /// next write or [`FirmwareSlot::arm`], so the slot's last few bytes
    /// may not be in flash yet.
    pub fn flash_mut(&mut self) -> &mut F {
        &mut self.flash
    }
}

impl<F: NorFlash, H: Handshake<F>> FirmwareSlot for FlashSlot<F, H> {
    type Error = FlashSlotError<F::Error, H::Error>;

    fn capacity(&self) -> u32 {
        self.capacity
    }

    fn erase_size(&self) -> u32 {
        // `new` refused a page that does not fit a `u32`.
        #[allow(clippy::cast_possible_truncation)]
        let page = F::ERASE_SIZE as u32;
        page
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error> {
        let end = self.span(offset, len as usize)?;
        if self.tail_len > 0 && self.tail_at >= offset && self.tail_at < end {
            // The page the held bytes belong to is starting over.
            self.drop_tail();
        }
        self.flash
            .erase(self.base + offset, self.base + end)
            .map_err(FlashSlotError::Flash)
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.span(offset, bytes.len())?;
        if bytes.is_empty() {
            return Ok(());
        }
        // `WRITE_SIZE <= MAX_WORD`, checked in `new`.
        #[allow(clippy::cast_possible_truncation)]
        let word = F::WRITE_SIZE as u32;
        // The tail-length addition cannot overflow: the tail is inside the slot.
        #[allow(clippy::cast_possible_truncation)]
        let continues = self.tail_len > 0 && offset == self.tail_at + self.tail_len as u32;
        if !continues {
            if !offset.is_multiple_of(word) {
                return Err(FlashSlotError::Misaligned);
            }
            // The Updater stepped back after a failure; the held bytes are
            // in a page it will erase again.
            self.drop_tail();
        }

        let mut rest = bytes;
        let mut at = offset;
        if continues {
            let take = (F::WRITE_SIZE - self.tail_len).min(rest.len());
            self.tail[self.tail_len..self.tail_len + take].copy_from_slice(&rest[..take]);
            self.tail_len += take;
            rest = &rest[take..];
            #[allow(clippy::cast_possible_truncation)]
            let step = take as u32;
            at += step;
            if self.tail_len < F::WRITE_SIZE {
                return Ok(());
            }
            let tail_at = self.tail_at;
            self.drop_tail();
            self.flash
                .write(self.base + tail_at, &self.tail[..F::WRITE_SIZE])
                .map_err(FlashSlotError::Flash)?;
        }

        let whole = rest.len() - rest.len() % F::WRITE_SIZE;
        if whole > 0 {
            self.flash
                .write(self.base + at, &rest[..whole])
                .map_err(FlashSlotError::Flash)?;
        }
        #[allow(clippy::cast_possible_truncation)]
        let step = whole as u32;
        at += step;
        let rest = &rest[whole..];
        if !rest.is_empty() {
            self.tail[..rest.len()].copy_from_slice(rest);
            self.tail_at = at;
            self.tail_len = rest.len();
        }
        Ok(())
    }

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.span(offset, buf.len())?;
        self.read_flash(offset, buf)
            .map_err(FlashSlotError::Flash)?;
        if self.tail_len > 0 {
            // Overlay the bytes still in RAM, over the erased flash under them.
            #[allow(clippy::cast_possible_truncation)]
            let tail_end = self.tail_at + self.tail_len as u32;
            let from = offset.max(self.tail_at);
            let to = end.min(tail_end);
            if from < to {
                let (from, to) = (from as usize, to as usize);
                let (offset, tail_at) = (offset as usize, self.tail_at as usize);
                buf[from - offset..to - offset]
                    .copy_from_slice(&self.tail[from - tail_at..to - tail_at]);
            }
        }
        Ok(())
    }

    fn arm(&mut self) -> Result<(), Self::Error> {
        self.flush_tail().map_err(FlashSlotError::Flash)?;
        self.handshake
            .arm(&mut self.flash)
            .map_err(FlashSlotError::Handshake)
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
