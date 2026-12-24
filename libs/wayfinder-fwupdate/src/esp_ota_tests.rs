//! `EspOtaHandshake` against `esp-bootloader-esp-idf`'s own `Ota`, over an
//! in-memory flash laid out like design 31 §3.1's table, with a small model
//! of the rollback bootloader standing in for the reset.
//!
//! These are the four cases design 31 §9 asks for. The booted slot is passed
//! to the handshake separately from `otadata`, as the MMU gives it to a real
//! board, so a handshake that read the slot back from `otadata` would fail
//! them.

use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;

use embedded_storage::nor_flash::ErrorType;
use embedded_storage::nor_flash::NorFlash;
use embedded_storage::nor_flash::NorFlashError;
use embedded_storage::nor_flash::NorFlashErrorKind;
use embedded_storage::nor_flash::ReadNorFlash;
use esp_bootloader_esp_idf::ota::Ota;
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::partitions::AppPartitionSubType;
use esp_bootloader_esp_idf::partitions::PartitionEntry;
use esp_bootloader_esp_idf::partitions::read_partition_table;

use crate::FlashSlot;
use crate::Handshake;
use crate::Rejection;
use crate::RunningState;
use crate::UpdateError;
use crate::Updater;
use crate::esp_ota::BootOutcome;
use crate::esp_ota::EspOtaHandshake;
use crate::esp_ota::OtaSlot;
use crate::tests::RUNNING;
use crate::tests::image;
use crate::tests::manifest_for;
use crate::tests::signer;

const PAGE: usize = 0x1000;
const OTA_0: u32 = 0x1000;
const OTA_1: u32 = 0x2000;
const SLOT_LEN: u32 = 0x1000;
/// `Ota::new` insists on exactly two pages.
const OTADATA: u32 = 0x4000;
const OTADATA_LEN: u32 = 0x2000;
/// Where `read_partition_table` looks, on every ESP32.
const TABLE: usize = 0x8000;
const FLASH_LEN: usize = 0x9000;
/// The two `otadata` entries, each a sector apart.
const ENTRY_0: usize = OTADATA as usize;
const ENTRY_1: usize = OTADATA as usize + PAGE;
const ERASED_SEQ: u32 = u32::MAX;

/// The whole flash, shared so a test can inspect it while a `FlashSlot` owns
/// a handle. The second field is how many more writes succeed before the
/// power goes (`None`: never), shared the same way.
#[derive(Clone)]
struct Flash(Rc<RefCell<Vec<u8>>>, Rc<Cell<Option<usize>>>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlashError;

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::Other
    }
}

impl Flash {
    /// A flash with the partition table written and everything else erased,
    /// which is what a board holds after `espflash` writes the OTA table.
    fn blank() -> Self {
        let mut data = vec![0xFF; FLASH_LEN];
        let entries: [(u8, u8, u32, u32, &str); 3] = [
            (0x01, 0x00, OTADATA, OTADATA_LEN, "otadata"),
            (0x00, 0x10, OTA_0, SLOT_LEN, "ota_0"),
            (0x00, 0x11, OTA_1, SLOT_LEN, "ota_1"),
        ];
        for (i, (ty, sub, offset, size, label)) in entries.into_iter().enumerate() {
            let e = &mut data[TABLE + 32 * i..TABLE + 32 * (i + 1)];
            e[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
            e[2] = ty;
            e[3] = sub;
            e[4..8].copy_from_slice(&offset.to_le_bytes());
            e[8..12].copy_from_slice(&size.to_le_bytes());
            e[12..28].fill(0);
            e[12..12 + label.len()].copy_from_slice(label.as_bytes());
            e[28..32].fill(0);
        }
        Self(Rc::new(RefCell::new(data)), Rc::new(Cell::new(None)))
    }

    /// Let `n` more writes through, then fail every one after: a power loss
    /// before write `n + 1`.
    fn lose_power_after(&self, n: usize) {
        self.1.set(Some(n));
    }

    /// Power back on: every write succeeds again.
    fn power_on(&self) {
        self.1.set(None);
    }

    fn seq(&self, entry: usize) -> u32 {
        let d = self.0.borrow();
        u32::from_le_bytes(d[entry..entry + 4].try_into().unwrap())
    }

    /// Both entries' sequence numbers.
    fn seqs(&self) -> [u32; 2] {
        [self.seq(ENTRY_0), self.seq(ENTRY_1)]
    }

    fn otadata_bytes(&self) -> Vec<u8> {
        self.0.borrow()[ENTRY_0..ENTRY_1 + PAGE].to_vec()
    }
}

impl embedded_storage::ReadStorage for Flash {
    type Error = FlashError;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashError> {
        let at = offset as usize;
        bytes.copy_from_slice(&self.0.borrow()[at..at + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        FLASH_LEN
    }
}

/// `esp-storage`'s `FlashStorage` writes through `Storage` by
/// read-modify-erase-write, so a plain overwrite models it.
impl embedded_storage::Storage for Flash {
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashError> {
        match self.1.get() {
            Some(0) => return Err(FlashError),
            Some(n) => self.1.set(Some(n - 1)),
            None => {}
        }
        let at = offset as usize;
        self.0.borrow_mut()[at..at + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
}

impl ErrorType for Flash {
    type Error = FlashError;
}

impl ReadNorFlash for Flash {
    const READ_SIZE: usize = 4;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashError> {
        embedded_storage::ReadStorage::read(self, offset, bytes)
    }

    fn capacity(&self) -> usize {
        FLASH_LEN
    }
}

impl NorFlash for Flash {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = PAGE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), FlashError> {
        self.0.borrow_mut()[from as usize..to as usize].fill(0xFF);
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashError> {
        embedded_storage::Storage::write(self, offset, bytes)
    }
}

/// The table's `otadata` entry. Leaked, as a board keeps its table buffer
/// in a `static`.
fn otadata_entry(flash: &Flash) -> PartitionEntry<'static> {
    let buf: &'static mut [u8] = Box::leak(vec![0u8; 3 * 32].into_boxed_slice());
    let table = read_partition_table(&mut flash.clone(), buf).unwrap();
    table
        .iter()
        .find(|e| e.label_as_str() == "otadata")
        .unwrap()
}

fn with_ota<R>(flash: &Flash, f: impl FnOnce(&mut Ota<'_, Flash>) -> R) -> R {
    let mut handle = flash.clone();
    let mut ota = Ota::new(otadata_entry(flash).as_embedded_storage(&mut handle), 2).unwrap();
    f(&mut ota)
}

fn subtype(slot: OtaSlot) -> AppPartitionSubType {
    match slot {
        OtaSlot::Ota0 => AppPartitionSubType::Ota0,
        OtaSlot::Ota1 => AppPartitionSubType::Ota1,
    }
}

fn selected(flash: &Flash) -> AppPartitionSubType {
    with_ota(flash, |ota| ota.current_app_partition().unwrap())
}

fn selected_state(flash: &Flash) -> OtaImageState {
    with_ota(flash, |ota| ota.current_ota_state().unwrap())
}

/// Put `otadata` in a state directly, the way an earlier image or the
/// bootloader left it.
fn select(flash: &Flash, slot: OtaSlot, state: OtaImageState) {
    with_ota(flash, |ota| {
        ota.set_current_app_partition(subtype(slot)).unwrap();
        ota.set_current_ota_state(state).unwrap();
    });
}

/// ESP-IDF's rollback bootloader, as far as the handshake can see it: a new
/// image goes on trial, an image still on trial at the next reset is
/// aborted and the other slot boots, and otherwise the selected slot boots
/// (`ota_0` when `otadata` is blank). Returns the slot it booted.
fn reset(flash: &Flash) -> OtaSlot {
    let blank = flash.seqs() == [ERASED_SEQ, ERASED_SEQ];
    if blank {
        return OtaSlot::Ota0;
    }
    let slot = match selected(flash) {
        AppPartitionSubType::Ota0 => OtaSlot::Ota0,
        AppPartitionSubType::Ota1 => OtaSlot::Ota1,
        other => panic!("selected {other:?}"),
    };
    match selected_state(flash) {
        OtaImageState::New => {
            with_ota(flash, |ota| {
                ota.set_current_ota_state(OtaImageState::PendingVerify)
            })
            .unwrap();
            slot
        }
        OtaImageState::PendingVerify => {
            with_ota(flash, |ota| {
                ota.set_current_ota_state(OtaImageState::Aborted)
            })
            .unwrap();
            slot.other()
        }
        OtaImageState::Aborted | OtaImageState::Invalid => slot.other(),
        _ => slot,
    }
}

fn handshake(flash: &Flash, booted: OtaSlot) -> EspOtaHandshake<'static> {
    EspOtaHandshake::new(otadata_entry(flash), booted)
}

fn slot_base(slot: OtaSlot) -> u32 {
    match slot {
        OtaSlot::Ota0 => OTA_0,
        OtaSlot::Ota1 => OTA_1,
    }
}

type Slot = FlashSlot<Flash, EspOtaHandshake<'static>>;

/// The updater a board builds after booting from `booted`, staging into the
/// slot the handshake names.
fn updater(flash: &Flash, booted: OtaSlot) -> Updater<Slot> {
    let h = handshake(flash, booted);
    let base = slot_base(h.staging());
    let slot = FlashSlot::new(flash.clone(), h, base, SLOT_LEN).unwrap();
    Updater::new(slot, signer().ed_pubkey(), RUNNING)
}

/// Push a whole image and `Finish` it, which arms the handshake. Returns the
/// image so a test can find where it landed.
fn push(flash: &Flash, booted: OtaSlot) -> Vec<u8> {
    let img = image(300);
    let mut u = updater(flash, booted);
    u.begin(&manifest_for(&img)).unwrap();
    let mut at = 0;
    while at < img.len() {
        let end = (at + 64).min(img.len());
        at = u.write_chunk(at as u32, &img[at..end]).unwrap() as usize;
    }
    u.finish().unwrap();
    img
}

fn staged_at(flash: &Flash, slot: OtaSlot, img: &[u8]) -> bool {
    let base = slot_base(slot) as usize;
    flash.0.borrow()[base..base + img.len()] == *img
}

fn state(flash: &Flash, booted: OtaSlot) -> RunningState {
    let mut h = handshake(flash, booted);
    let mut f = flash.clone();
    Handshake::<Flash>::running_state(&mut h, &mut f).unwrap()
}

fn outcome(flash: &Flash, booted: OtaSlot) -> BootOutcome {
    handshake(flash, booted)
        .boot_outcome(&mut flash.clone())
        .unwrap()
}

fn confirm(flash: &Flash, booted: OtaSlot) {
    let mut h = handshake(flash, booted);
    let mut f = flash.clone();
    Handshake::<Flash>::confirm(&mut h, &mut f).unwrap();
}

#[test]
fn the_staging_slot_is_the_one_not_booted() {
    let flash = Flash::blank();
    assert_eq!(handshake(&flash, OtaSlot::Ota0).staging(), OtaSlot::Ota1);
    assert_eq!(handshake(&flash, OtaSlot::Ota1).staging(), OtaSlot::Ota0);
}

#[test]
fn a_blank_otadata_is_confirmed_and_takes_its_first_update_into_ota_1() {
    let flash = Flash::blank();
    let booted = reset(&flash);
    assert_eq!(booted, OtaSlot::Ota0);
    assert_eq!(state(&flash, booted), RunningState::Confirmed);
    assert_eq!(outcome(&flash, booted), BootOutcome::Confirmed);

    let img = push(&flash, booted);

    assert!(staged_at(&flash, OtaSlot::Ota1, &img));
    assert!(
        !staged_at(&flash, OtaSlot::Ota0, &img),
        "staged over the running image"
    );
    // Design 31 §9: selecting `ota_1` straight from blank writes sequence 0,
    // which the library reads back only by wrapping.
    let mut seqs = flash.seqs();
    seqs.sort_unstable();
    assert_eq!(seqs, [1, 2]);
    assert_eq!(selected(&flash), AppPartitionSubType::Ota1);
    assert_eq!(selected_state(&flash), OtaImageState::New);

    // And the bootloader tries it.
    assert_eq!(reset(&flash), OtaSlot::Ota1);
}

#[test]
fn confirm_on_a_blank_otadata_writes_nothing() {
    let flash = Flash::blank();
    let before = flash.otadata_bytes();
    confirm(&flash, OtaSlot::Ota0);
    assert_eq!(flash.otadata_bytes(), before);
}

#[test]
fn an_image_on_trial_is_on_probation_and_refuses_begin() {
    for trial in [OtaImageState::New, OtaImageState::PendingVerify] {
        let flash = Flash::blank();
        select(&flash, OtaSlot::Ota0, OtaImageState::Valid);
        select(&flash, OtaSlot::Ota1, trial);
        let booted = OtaSlot::Ota1;

        assert_eq!(state(&flash, booted), RunningState::Probation, "{trial:?}");
        assert_eq!(outcome(&flash, booted), BootOutcome::Probation, "{trial:?}");
        let mut u = updater(&flash, booted);
        let r = u.begin(&manifest_for(&image(300)));
        assert!(
            matches!(r, Err(UpdateError::Rejected(Rejection::OnProbation))),
            "{trial:?}: {r:?}"
        );
    }
}

#[test]
fn a_full_update_goes_on_probation_then_confirms() {
    let flash = Flash::blank();
    let first = reset(&flash);
    push(&flash, first);
    let booted = reset(&flash);
    assert_eq!(booted, OtaSlot::Ota1);
    assert_eq!(state(&flash, booted), RunningState::Probation);
    assert_eq!(outcome(&flash, booted), BootOutcome::Probation);

    confirm(&flash, booted);

    assert_eq!(selected_state(&flash), OtaImageState::Valid);
    assert_eq!(state(&flash, booted), RunningState::Confirmed);
    assert_eq!(outcome(&flash, booted), BootOutcome::Confirmed);
    // The next update goes into the slot this image did not boot from.
    let img = push(&flash, booted);
    assert!(staged_at(&flash, OtaSlot::Ota0, &img));
    assert_eq!(selected(&flash), AppPartitionSubType::Ota0);
    assert_eq!(selected_state(&flash), OtaImageState::New);
    assert_eq!(reset(&flash), OtaSlot::Ota0);
}

#[test]
fn after_a_revert_the_image_is_confirmed_and_reports_the_revert() {
    let flash = Flash::blank();
    push(&flash, reset(&flash));
    // Tried once, never confirmed, reset again: reverted.
    assert_eq!(reset(&flash), OtaSlot::Ota1);
    let booted = reset(&flash);
    assert_eq!(booted, OtaSlot::Ota0);
    assert_eq!(selected(&flash), AppPartitionSubType::Ota1);
    assert_eq!(selected_state(&flash), OtaImageState::Aborted);

    assert_eq!(state(&flash, booted), RunningState::Confirmed);
    assert_eq!(outcome(&flash, booted), BootOutcome::Reverted);
    // Confirm writes only when the booted slot is the selected one, so it
    // leaves the revert as it found it.
    let before = flash.otadata_bytes();
    confirm(&flash, booted);
    assert_eq!(flash.otadata_bytes(), before);

    // A later push is accepted, lands on the aborted slot, and is tried.
    let img = push(&flash, booted);
    assert!(staged_at(&flash, OtaSlot::Ota1, &img));
    assert!(!staged_at(&flash, OtaSlot::Ota0, &img));
    assert_eq!(selected(&flash), AppPartitionSubType::Ota1);
    assert_eq!(selected_state(&flash), OtaImageState::New);
    assert_eq!(reset(&flash), OtaSlot::Ota1);
}

#[test]
fn confirm_does_not_rewrite_an_image_already_confirmed() {
    let flash = Flash::blank();
    select(&flash, OtaSlot::Ota0, OtaImageState::Valid);
    let before = flash.otadata_bytes();
    confirm(&flash, OtaSlot::Ota0);
    assert_eq!(flash.otadata_bytes(), before);
}

#[test]
fn a_blank_otadata_booted_from_ota_1_never_writes_sequence_0() {
    // Not a state a board should reach, since a blank `otadata` boots
    // `ota_0`. The rule is the same anyway: no entry ever gets sequence 0.
    let flash = Flash::blank();
    let img = push(&flash, OtaSlot::Ota1);
    assert!(staged_at(&flash, OtaSlot::Ota0, &img));
    assert!(!flash.seqs().contains(&0), "{:?}", flash.seqs());
    assert_eq!(selected(&flash), AppPartitionSubType::Ota0);
    assert_eq!(selected_state(&flash), OtaImageState::New);
}

#[test]
fn only_the_two_ota_slots_are_slots() {
    let flash = Flash::blank();
    let buf: &'static mut [u8] = Box::leak(vec![0u8; 3 * 32].into_boxed_slice());
    let table = read_partition_table(&mut flash.clone(), buf).unwrap();
    let kinds: Vec<_> = table.iter().map(|e| OtaSlot::of(&e)).collect();
    assert_eq!(kinds, [None, Some(OtaSlot::Ota0), Some(OtaSlot::Ota1)]);
    assert_eq!(
        OtaSlot::Ota1.find(&table).unwrap().map(|e| e.offset()),
        Some(OTA_1)
    );
}

/// The board's state before its next `arm`, reached through the handshake
/// itself: returns the flash and the slot the image runs from.
fn history(updates: usize, revert_last: bool) -> (Flash, OtaSlot) {
    let flash = Flash::blank();
    let mut booted = reset(&flash);
    for _ in 0..updates {
        push(&flash, booted);
        booted = reset(&flash);
        confirm(&flash, booted);
    }
    if revert_last {
        push(&flash, booted);
        assert_eq!(reset(&flash), booted.other());
        booted = reset(&flash);
    }
    (flash, booted)
}

/// Design 31 §3.7: an armed image is booted only on trial. A power loss at
/// any point inside `arm` must leave either the running image selected or
/// the staged one selected *and* on trial, never the staged one selected as
/// though it had already confirmed. Each history reuses a different
/// `otadata` entry: a blank one, one left `Undefined` by the blank-start
/// selection, one a previous image confirmed `Valid`, and the `Aborted` one
/// a revert left.
#[test]
fn a_power_loss_inside_arm_never_boots_the_staged_image_confirmed() {
    let histories = [(0, false), (1, false), (2, false), (3, false), (1, true)];
    for (updates, revert) in histories {
        for writes in 0.. {
            let (flash, booted) = history(updates, revert);
            let staging = booted.other();
            let mut h = handshake(&flash, booted);
            flash.lose_power_after(writes);
            let armed = Handshake::<Flash>::arm(&mut h, &mut flash.clone());
            flash.power_on();

            let next = reset(&flash);
            let case = format!("{updates} updates, revert {revert}, {writes} writes");
            if next == staging {
                assert_eq!(outcome(&flash, next), BootOutcome::Probation, "{case}");
                assert_eq!(state(&flash, next), RunningState::Probation, "{case}");
            } else {
                assert_eq!(next, booted, "{case}");
                assert_eq!(state(&flash, next), RunningState::Confirmed, "{case}");
            }
            if armed.is_ok() {
                assert_eq!(next, staging, "{case}: armed but not tried");
                break;
            }
        }
    }
}

/// The CRC the bootloader checks an `otadata` entry's sequence number with
/// (`esp_rom_crc32_le` seeded with `u32::MAX`).
fn seq_crc(seq: u32) -> u32 {
    let mut crc = 0u32;
    for byte in seq.to_le_bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// The slot ESP-IDF's bootloader selects: the highest sequence number among
/// the entries whose CRC matches. [`selected`] is the library's answer, which
/// does not look at the CRC.
fn bootloader_selects(flash: &Flash) -> Option<OtaSlot> {
    let data = flash.0.borrow();
    let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    [ENTRY_0, ENTRY_1]
        .into_iter()
        .filter(|&e| word(e) != ERASED_SEQ && word(e + 28) == seq_crc(word(e)))
        .map(word)
        .max()
        .map(|seq| match (seq - 1) % 2 {
            0 => OtaSlot::Ota0,
            _ => OtaSlot::Ota1,
        })
}

/// A power loss inside the write of an entry, rather than between writes, can
/// leave a new sequence number with a CRC that does not match. The bootloader
/// ignores that entry, so an update pushed afterwards must not take it as
/// already selecting the staging slot.
///
/// Each history tears another entry: a never-used one, one a previous image
/// confirmed, and the `Aborted` one a revert left.
#[test]
fn an_update_after_a_torn_otadata_entry_is_booted() {
    for (updates, revert) in [(1, false), (2, false), (3, false), (1, true)] {
        let case = format!("{updates} updates, revert {revert}");
        let (flash, booted) = history(updates, revert);
        let [seq_0, seq_1] = flash.seqs();
        // The booted slot's entry holds an odd number for `ota_0`.
        let booted_is_0 = (seq_0 % 2 == 1) == (booted == OtaSlot::Ota0);
        let torn = if booted_is_0 { ENTRY_1 } else { ENTRY_0 };

        // `arm` was writing the staging slot's next number, and only the
        // number landed.
        let next = seq_0.max(seq_1) + if revert { 2 } else { 1 };
        flash.0.borrow_mut()[torn..torn + 4].copy_from_slice(&next.to_le_bytes());
        assert_eq!(bootloader_selects(&flash), Some(booted), "{case}");
        assert_eq!(outcome(&flash, booted), BootOutcome::Confirmed, "{case}");

        push(&flash, booted);
        assert_eq!(
            bootloader_selects(&flash),
            Some(booted.other()),
            "{case}: the bootloader never tries the update"
        );
        assert_eq!(selected_state(&flash), OtaImageState::New, "{case}");
    }
}
