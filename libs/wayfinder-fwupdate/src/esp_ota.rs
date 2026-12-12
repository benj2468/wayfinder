//! The ESP32's bootloader [`Handshake`]: ESP-IDF's two OTA app slots and the
//! `otadata` partition that selects between them (design 31 §3.1, §9).
//!
//! The staging slot is the OTA slot the board did **not** boot from, and this
//! type works that out itself. It never asks `otadata` which slot comes next,
//! because in two of the states a board is normally in, the library's
//! `OtaUpdater::next_partition` names the running image:
//!
//! - **Blank `otadata`**, both sequence numbers erased. Every board is in this
//!   state after the one-time reflash to the OTA partition table. The
//!   bootloader boots `ota_0`, and nothing is on trial.
//! - **After a revert.** The selected entry is the `Aborted` slot, and the
//!   board booted the other one.
//!
//! [`running_state`](Handshake::running_state) answers
//! [`Probation`](RunningState::Probation) only when the booted slot is the
//! selected one and its state is `New` or `PendingVerify`. Both states above
//! are [`Confirmed`](RunningState::Confirmed), never an error. Since #323 the
//! [`Updater`](crate::Updater) refuses `Begin` on probation and fails it on
//! an error, so either answer here would stop the board from ever taking an
//! update.
//!
//! A revert reaches status at boot instead, through [`boot_outcome`]
//! (`last_attempt` in the management API), as it does on the nRF.
//!
//! All `otadata` reads and writes go through `esp-bootloader-esp-idf`'s own
//! [`Ota`], not a copy of its format. The host tests run against that same
//! code, with the library's `std` feature.
//!
//! [`boot_outcome`]: EspOtaHandshake::boot_outcome

use esp_bootloader_esp_idf::ota::Ota;
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::partitions::AppPartitionSubType;
use esp_bootloader_esp_idf::partitions::Error;
use esp_bootloader_esp_idf::partitions::PartitionEntry;
use esp_bootloader_esp_idf::partitions::PartitionTable;
use esp_bootloader_esp_idf::partitions::PartitionType;

use crate::Handshake;
use crate::RunningState;

/// How many OTA app slots design 31 §3.1's table declares. `Ota` takes the
/// count, so that its sequence arithmetic is modulo the right number.
const OTA_SLOTS: usize = 2;

/// One of the two OTA app slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaSlot {
    /// `ota_0`, which the bootloader boots when `otadata` is blank.
    Ota0,
    /// `ota_1`.
    Ota1,
}

impl OtaSlot {
    /// The slot `entry` is, or `None` if it is not an OTA app partition the
    /// two-slot layout uses (`factory`, `test`, `ota_2`.., or a data
    /// partition).
    pub fn of(entry: &PartitionEntry<'_>) -> Option<Self> {
        match entry.partition_type() {
            PartitionType::App(AppPartitionSubType::Ota0) => Some(Self::Ota0),
            PartitionType::App(AppPartitionSubType::Ota1) => Some(Self::Ota1),
            _ => None,
        }
    }

    /// The other slot.
    pub fn other(self) -> Self {
        match self {
            Self::Ota0 => Self::Ota1,
            Self::Ota1 => Self::Ota0,
        }
    }

    /// This slot's entry in `table`, where a board finds its offset and
    /// size. `None` if the table does not declare it.
    pub fn find<'p>(self, table: &PartitionTable<'p>) -> Result<Option<PartitionEntry<'p>>, Error> {
        table.find_partition(PartitionType::App(self.subtype()))
    }

    fn subtype(self) -> AppPartitionSubType {
        match self {
            Self::Ota0 => AppPartitionSubType::Ota0,
            Self::Ota1 => AppPartitionSubType::Ota1,
        }
    }
}

/// What the bootloader did on this reset, as the image it booted can read
/// it from `otadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootOutcome {
    /// Nothing on trial: a confirmed image, or a blank `otadata`.
    Confirmed,
    /// The bootloader is trying this image. A reset before
    /// [`confirm`](Handshake::confirm) reverts it.
    Probation,
    /// The bootloader reverted an image that never confirmed and booted
    /// this one, the previous image, instead. The board reports it as
    /// `FirmwareAttemptOutcome::Reverted`.
    Reverted,
}

/// The [`Handshake`] with ESP-IDF's rollback-enabled second-stage bootloader
/// through `otadata`.
///
/// `F` is the whole flash, the same one the [`FlashSlot`](crate::FlashSlot)
/// stages through: `otadata` is reached through its partition entry, which
/// carries the partition's absolute offset.
#[derive(Debug, Clone, Copy)]
pub struct EspOtaHandshake<'p> {
    otadata: PartitionEntry<'p>,
    booted: OtaSlot,
}

impl<'p> EspOtaHandshake<'p> {
    /// The handshake through `otadata`, for an image booted from `booted`.
    ///
    /// A board reads `booted` from `PartitionTable::booted_partition` (the
    /// MMU's mapping, not `otadata`) and turns it into an [`OtaSlot`] with
    /// [`OtaSlot::of`]. `otadata` is the table's `data, ota` entry. A wrong
    /// one is refused on first use, as `Error::InvalidPartition`.
    pub fn new(otadata: PartitionEntry<'p>, booted: OtaSlot) -> Self {
        Self { otadata, booted }
    }

    /// The slot an update is staged into: the one this image did not boot
    /// from. The board builds its [`FlashSlot`](crate::FlashSlot) over this
    /// slot's partition.
    pub fn staging(&self) -> OtaSlot {
        self.booted.other()
    }

    /// What the bootloader did on this reset. A board calls it once at boot,
    /// to start probation or to report a revert.
    pub fn boot_outcome<F: embedded_storage::Storage>(
        &self,
        flash: &mut F,
    ) -> Result<BootOutcome, Error> {
        let _ = flash;
        todo!()
    }
}

impl<F: embedded_storage::Storage> Handshake<F> for EspOtaHandshake<'_> {
    type Error = Error;

    fn arm(&mut self, flash: &mut F) -> Result<(), Error> {
        let _ = flash;
        todo!()
    }

    fn confirm(&mut self, flash: &mut F) -> Result<(), Error> {
        let _ = flash;
        todo!()
    }

    fn running_state(&mut self, flash: &mut F) -> Result<RunningState, Error> {
        let _ = flash;
        todo!()
    }
}

#[allow(dead_code)]
fn ota<'a, F: embedded_storage::Storage>(
    otadata: PartitionEntry<'a>,
    flash: &'a mut F,
) -> Result<Ota<'a, F>, Error> {
    Ota::new(otadata.as_embedded_storage(flash), OTA_SLOTS)
}

#[allow(dead_code)]
const _: Option<OtaImageState> = None;
