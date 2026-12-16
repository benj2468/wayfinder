//! The one SPI flash, shared.
//!
//! Two things can write an ESP board's flash: the durable identity store
//! ([`identity`](crate::identity)) and, on a board that takes firmware
//! updates, its update slot (`bins/wayfinder-esp32`'s `fwslot`, which stages
//! an image into the OTA slot not running and selects it through `otadata`). `esp-storage`'s `FlashStorage`
//! is built from the one `FLASH` peripheral, so it lives in a `RefCell` and
//! each user holds a [`BoardFlash`] handle to it. Every operation borrows the
//! cell for itself and returns it, so no two users' operations interleave.
//!
//! A `RefCell` rather than a mutex because every user runs on the one
//! `esp-rtos` executor, on core 0, and an operation is a blocking call that
//! never yields: nothing can be inside one when another starts. The
//! `libs/wayfinder-nrf` boards share their `Nvmc` the same way, through
//! `embassy-sync`'s `NoopRawMutex`.
//!
//! The handle implements both flash traits its users name: `NorFlash`, which
//! `FlashStore` and `FlashSlot` write through, and `embedded_storage::Storage`,
//! which `esp-bootloader-esp-idf` reads the partition table and writes
//! `otadata` through. Each delegates to `FlashStorage`'s own impl.

use core::cell::RefCell;

use embedded_storage::ReadStorage;
use embedded_storage::Storage;
use embedded_storage::nor_flash::ErrorType;
use embedded_storage::nor_flash::NorFlash;
use embedded_storage::nor_flash::ReadNorFlash;
use esp_hal::peripherals::FLASH;
use esp_storage::FlashStorage;
use esp_storage::FlashStorageError;
use static_cell::StaticCell;

/// A handle to the board's flash, addressed as the part is (absolute
/// offsets). Cheap to copy; see the module docs for why sharing is sound.
#[derive(Clone, Copy)]
pub struct BoardFlash(&'static RefCell<FlashStorage<'static>>);

/// Put the flash behind its cell. Call once, at bring-up; a second call
/// panics (the cell is already taken), which is a bring-up bug, not a runtime
/// one.
pub fn share(flash: FLASH<'static>) -> BoardFlash {
    static CELL: StaticCell<RefCell<FlashStorage<'static>>> = StaticCell::new();
    BoardFlash(CELL.init(RefCell::new(FlashStorage::new(flash))))
}

impl BoardFlash {
    /// The flash's erase sector.
    pub const SECTOR_SIZE: u32 = FlashStorage::SECTOR_SIZE;
}

impl ErrorType for BoardFlash {
    type Error = FlashStorageError;
}

impl ReadNorFlash for BoardFlash {
    const READ_SIZE: usize = FlashStorage::READ_SIZE;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        ReadNorFlash::read(&mut *self.0.borrow_mut(), offset, bytes)
    }

    fn capacity(&self) -> usize {
        ReadNorFlash::capacity(&*self.0.borrow())
    }
}

impl NorFlash for BoardFlash {
    const WRITE_SIZE: usize = FlashStorage::WRITE_SIZE;
    const ERASE_SIZE: usize = FlashStorage::ERASE_SIZE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        self.0.borrow_mut().erase(from, to)
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        NorFlash::write(&mut *self.0.borrow_mut(), offset, bytes)
    }
}

impl ReadStorage for BoardFlash {
    type Error = FlashStorageError;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        ReadStorage::read(&mut *self.0.borrow_mut(), offset, bytes)
    }

    fn capacity(&self) -> usize {
        ReadStorage::capacity(&*self.0.borrow())
    }
}

impl Storage for BoardFlash {
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        Storage::write(&mut *self.0.borrow_mut(), offset, bytes)
    }
}
