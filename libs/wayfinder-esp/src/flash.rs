//! The one SPI flash, shared.
//!
//! Three things can write an ESP board's flash: the durable identity store
//! ([`identity`](crate::identity)), the revocation list
//! ([`revocations`](crate::revocations)) and, on a board that takes firmware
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

use embassy_embedded_hal::flash::partition::BlockingPartition;
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embedded_storage::ReadStorage;
use embedded_storage::Storage;
use embedded_storage::nor_flash::ErrorType;
use embedded_storage::nor_flash::NorFlash;
use embedded_storage::nor_flash::ReadNorFlash;
use esp_hal::peripherals::FLASH;
use esp_storage::FlashStorage;
use esp_storage::FlashStorageError;
use static_cell::StaticCell;
use tracing::error;

/// A handle to the board's flash, addressed as the part is (absolute
/// offsets). Cheap to copy; see the module docs for why sharing is sound.
#[derive(Clone, Copy)]
pub struct BoardFlash(&'static RefCell<FlashStorage<'static>>);

/// One store's view of the flash: its own two pages, addressed from 0. An
/// access outside them is refused.
pub type StorePart = BlockingPartition<'static, NoopRawMutex, BoardFlash>;

/// The two erase pages a `FlashStore` ping-pongs between.
pub const STORE_SIZE: u32 = 2 * BoardFlash::SECTOR_SIZE;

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

    /// Look up the partition called `label` in the table the bootloader already
    /// used, returning its flash offset, or `None` (logged) if there is no such
    /// partition or it cannot hold a store's two erase pages.
    ///
    /// Reading the table rather than trusting a constant is what keeps a store
    /// in step with `partitions.csv`: see [`identity`](crate::identity)'s
    /// module docs. The buffer is the table's maximum size, 3 KiB of a stack of
    /// 100 KiB or more on every ESP board, so call this only during bring-up
    /// and from a function that is not inlined into the main task.
    pub fn store_offset(&mut self, label: &str) -> Option<u32> {
        let mut buf = [0u8; esp_bootloader_esp_idf::partitions::PARTITION_TABLE_MAX_LEN];
        let table = match esp_bootloader_esp_idf::partitions::read_partition_table(self, &mut buf) {
            Ok(table) => table,
            Err(e) => {
                error!(?e, "the partition table could not be read");
                return None;
            }
        };
        let entry = (0..table.len())
            .filter_map(|i| table.get_partition(i).ok())
            .find(|entry| entry.label_as_str() == label);
        let Some(entry) = entry else {
            error!(
                partition = label,
                "no such partition in the table; was this image flashed without \
                 its `partitions.csv`?"
            );
            return None;
        };
        // `FlashStore` bounds its two pages against the whole chip, which is
        // not the question: they must fit the partition declared for them.
        let (offset, len) = (entry.offset(), entry.len());
        if len < STORE_SIZE || !offset.is_multiple_of(Self::SECTOR_SIZE) {
            error!(
                partition = label,
                offset, len, "the store partition does not hold two whole erase pages"
            );
            return None;
        }
        Some(offset)
    }

    /// The first two pages of the partition called `label`, for a store that
    /// must not reach anything else; `None` as for
    /// [`store_offset`](Self::store_offset).
    ///
    /// For the revocation list, the one caller. A second call panics (the cell
    /// is already taken).
    pub fn store_pages(mut self, label: &str) -> Option<StorePart> {
        static CELL: StaticCell<Mutex<NoopRawMutex, RefCell<BoardFlash>>> = StaticCell::new();
        let offset = self.store_offset(label)?;
        let flash = CELL.init(Mutex::new(RefCell::new(self)));
        Some(BlockingPartition::new(flash, offset, STORE_SIZE))
    }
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
