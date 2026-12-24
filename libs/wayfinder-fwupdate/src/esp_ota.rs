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
//! code, with the library's `std` feature. The library compares sequence
//! numbers without checking an entry's CRC, which the bootloader does, so it
//! reads the flash through [`HideTorn`].
//!
//! [`boot_outcome`]: EspOtaHandshake::boot_outcome

use esp_bootloader_esp_idf::ota::Ota;
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::partitions::AppPartitionSubType;
use esp_bootloader_esp_idf::partitions::Error;
use esp_bootloader_esp_idf::partitions::PartitionEntry;
use esp_bootloader_esp_idf::partitions::PartitionTable;
use esp_bootloader_esp_idf::partitions::PartitionType;

use embedded_storage::ReadStorage;
use embedded_storage::Storage;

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
        Ok(match self.selection(flash)? {
            None => BootOutcome::Confirmed,
            Some((slot, state)) if slot == self.booted => {
                if on_trial(state) {
                    BootOutcome::Probation
                } else {
                    BootOutcome::Confirmed
                }
            }
            // The bootloader booted a slot `otadata` does not select. With a
            // rollback-enabled bootloader that is the revert: it marks the
            // trial image `Aborted` (or an earlier image of ours marked it
            // `Invalid`) and boots the other slot.
            Some((_, OtaImageState::Aborted | OtaImageState::Invalid)) => BootOutcome::Reverted,
            // Selected but not booted for another reason, such as an image
            // that failed the bootloader's own checks. Nothing is on trial.
            Some(_) => BootOutcome::Confirmed,
        })
    }

    /// The slot `otadata` selects and its state, or `None` when `otadata` is
    /// blank. The library calls blank `InvalidState`, and a blank `otadata`
    /// is a normal state (design 31 §9, requirement 1), so it is not an
    /// error here.
    fn selection<F: embedded_storage::Storage>(
        &self,
        flash: &mut F,
    ) -> Result<Option<(OtaSlot, OtaImageState)>, Error> {
        let mut flash = HideTorn::new(flash, self.otadata);
        let mut ota = ota(self.otadata, &mut flash)?;
        let state = match ota.current_ota_state() {
            Ok(state) => state,
            Err(Error::InvalidState) => return Ok(None),
            Err(e) => return Err(e),
        };
        let slot = match ota.current_app_partition()? {
            AppPartitionSubType::Ota0 => OtaSlot::Ota0,
            AppPartitionSubType::Ota1 => OtaSlot::Ota1,
            // Two slots means the library computes 0 or 1. Anything else is an
            // `otadata` this layout did not write.
            _ => return Err(Error::Invalid),
        };
        Ok(Some((slot, state)))
    }
}

/// `New` is armed and not yet booted; `PendingVerify` is booted once and not
/// confirmed. Either way, a reset that finds it still so reverts.
fn on_trial(state: OtaImageState) -> bool {
    matches!(state, OtaImageState::New | OtaImageState::PendingVerify)
}

impl<F: embedded_storage::Storage> Handshake<F> for EspOtaHandshake<'_> {
    type Error = Error;

    /// Select the staging slot with its state already `New`, which the
    /// rollback bootloader turns into `PendingVerify` on the trial boot.
    ///
    /// The state is written into the `otadata` entry *before* the write
    /// that selects it. `set_current_app_partition` replaces only the
    /// entry's sequence number and keeps whatever state the entry last held,
    /// which on a reused entry is a previous image's `Valid`. Selecting first
    /// and setting `New` after would leave one sector write in which a power
    /// loss boots the new image as already confirmed, never to revert. In
    /// this order, a power loss before the selecting write leaves the running
    /// image selected, and one after it leaves the new image on trial. The
    /// sequence arithmetic stays the library's: this writes only the state
    /// field of the entry the library will write next.
    ///
    /// On a blank `otadata`, selecting `ota_1` straight away writes sequence
    /// number 0, which the library reads back only because `u32` wraps
    /// (design 31 §9). So from blank `ota_0` is selected first, at sequence
    /// 1, and `ota_1` after it, at 2. Re-arming the slot already selected
    /// (after a revert) writes no new sequence number, only its state.
    fn arm(&mut self, flash: &mut F) -> Result<(), Error> {
        let staging = self.staging();
        let selection = self.selection(flash)?;
        let flash = &mut HideTorn::new(flash, self.otadata);
        match selection {
            Some((slot, _)) if slot == staging => {
                return ota(self.otadata, flash)?.set_current_ota_state(OtaImageState::New);
            }
            None if staging == OtaSlot::Ota1 => {
                ota(self.otadata, flash)?.set_current_app_partition(OtaSlot::Ota0.subtype())?;
            }
            _ => {}
        }
        let mut region = self.otadata.as_embedded_storage(flash);
        let entry = next_entry(&mut region)?;
        let mut bytes = [0u8; ENTRY_LEN];
        region.read(entry, &mut bytes)?;
        bytes[STATE_AT..STATE_AT + 4].copy_from_slice(&(OtaImageState::New as u32).to_le_bytes());
        region.write(entry, &bytes)?;
        ota(self.otadata, flash)?.set_current_app_partition(staging.subtype())
    }

    /// Mark the booted image `Valid` if it is on trial. The library's setters
    /// act on the *selected* entry, so this writes only when that is the
    /// booted slot. It writes nothing on a blank `otadata`, on an image
    /// already confirmed, or after a revert, whose `Aborted` entry is the
    /// record of the revert.
    fn confirm(&mut self, flash: &mut F) -> Result<(), Error> {
        match self.selection(flash)? {
            Some((slot, state)) if slot == self.booted && on_trial(state) => {
                ota(self.otadata, &mut HideTorn::new(flash, self.otadata))?
                    .set_current_ota_state(OtaImageState::Valid)
            }
            _ => Ok(()),
        }
    }

    /// `Probation` only for the booted slot, selected and on trial. A blank
    /// `otadata` and the state after a revert are `Confirmed` (design 31 §9's
    /// two requirements), so neither stops `Begin`.
    fn running_state(&mut self, flash: &mut F) -> Result<RunningState, Error> {
        Ok(match self.boot_outcome(flash)? {
            BootOutcome::Probation => RunningState::Probation,
            BootOutcome::Confirmed | BootOutcome::Reverted => RunningState::Confirmed,
        })
    }
}

/// The two `otadata` entries' offsets inside the partition, a sector apart
/// (ESP-IDF's `esp_ota_select_entry_t` layout, as the library reads it).
const ENTRIES: [u32; 2] = [0x0000, 0x1000];
/// One entry: `ota_seq: u32`, `seq_label: [u8; 20]`, `ota_state: u32`,
/// `crc: u32`, little-endian.
const ENTRY_LEN: usize = 32;
/// Where `ota_state` sits in an entry.
const STATE_AT: usize = 24;
/// Where the CRC of `ota_seq` sits in an entry.
const CRC_AT: usize = 28;
/// An erased entry's sequence number: no selection.
const ERASED_SEQ: u32 = u32::MAX;

/// The flash, with an `otadata` entry whose CRC does not match read as erased.
///
/// Such an entry is what a power loss in the middle of writing it leaves. The
/// bootloader ignores it, but the library goes by its sequence number: `arm`
/// would find the staging slot already selected, or number its own entry after
/// one the bootloader never sees, and no update would ever boot.
///
/// Only a read of a whole entry is checked, which is how the library and this
/// module read them.
struct HideTorn<'f, F> {
    flash: &'f mut F,
    /// The entries' absolute addresses.
    entries: [u32; 2],
}

impl<'f, F> HideTorn<'f, F> {
    fn new(flash: &'f mut F, otadata: PartitionEntry<'_>) -> Self {
        Self {
            flash,
            entries: ENTRIES.map(|at| otadata.offset() + at),
        }
    }
}

impl<F: ReadStorage> ReadStorage for HideTorn<'_, F> {
    type Error = F::Error;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.flash.read(offset, bytes)?;
        if self.entries.contains(&offset)
            && let Ok(entry) = <&mut [u8; ENTRY_LEN]>::try_from(bytes)
            && torn(entry)
        {
            entry.fill(0xFF);
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.flash.capacity()
    }
}

impl<F: Storage> Storage for HideTorn<'_, F> {
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.flash.write(offset, bytes)
    }
}

/// Whether `entry` holds a sequence number its CRC does not match. An erased
/// number selects nothing, whatever the rest says: `arm` leaves an entry so
/// between its two writes, with the state already in it.
fn torn(entry: &[u8; ENTRY_LEN]) -> bool {
    let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| entry[at + i]));
    let seq = word(0);
    seq != ERASED_SEQ && word(CRC_AT) != seq_crc(seq)
}

/// The CRC the bootloader checks a sequence number with: `esp_rom_crc32_le`
/// seeded with `u32::MAX`. The library's own is private.
fn seq_crc(seq: u32) -> u32 {
    !seq.to_le_bytes().iter().fold(0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc: u32, _| {
            (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg())
        })
    })
}

/// The offset of the entry `set_current_app_partition` writes when it
/// changes the selection: the one *not* holding the highest sequence number,
/// or the first when both are erased. This is the library's private
/// `current_slot().next()`, which its public API does not expose, and the
/// test `a_power_loss_inside_arm_never_boots_the_staged_image_confirmed`
/// fails if the two ever disagree.
fn next_entry<S: embedded_storage::Storage<Error = Error>>(region: &mut S) -> Result<u32, Error> {
    let mut entries = [[0u8; ENTRY_LEN]; 2];
    for (at, buf) in ENTRIES.iter().zip(entries.iter_mut()) {
        region.read(*at, buf)?;
    }
    let [s0, s1] = entries.map(|e| u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
    // The current entry is the one the library reads the selection from.
    let current_is_0 = match (s0, s1) {
        (ERASED_SEQ, ERASED_SEQ) => return Ok(ENTRIES[0]),
        (ERASED_SEQ, _) => false,
        (_, ERASED_SEQ) => true,
        _ => s0 > s1,
    };
    Ok(if current_is_0 { ENTRIES[1] } else { ENTRIES[0] })
}

/// `esp-bootloader-esp-idf`'s view of `otadata`, borrowing `flash` for one
/// operation. Cheap: it reads nothing until asked.
fn ota<'a, F: embedded_storage::Storage>(
    otadata: PartitionEntry<'a>,
    flash: &'a mut F,
) -> Result<Ota<'a, F>, Error> {
    Ota::new(otadata.as_embedded_storage(flash), OTA_SLOTS)
}
