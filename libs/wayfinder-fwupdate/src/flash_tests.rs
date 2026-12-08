//! `FlashSlot` against a flash that is stricter than either board's: every
//! read and write must be whole words, and a word is written once per erase.

use embedded_storage::nor_flash::ErrorType;
use embedded_storage::nor_flash::NorFlash;
use embedded_storage::nor_flash::NorFlashError;
use embedded_storage::nor_flash::NorFlashErrorKind;
use embedded_storage::nor_flash::ReadNorFlash;

use crate::FirmwareSlot;
use crate::FlashSlot;
use crate::FlashSlotError;
use crate::Handshake;
use crate::LayoutError;
use crate::RunningState;
use crate::Updater;
use crate::tests::RUNNING;
use crate::tests::image;
use crate::tests::manifest_for;
use crate::tests::signer;

const PAGE: usize = 64;
const FLASH_LEN: usize = 16 * PAGE;
/// The slot sits inside the flash with pages either side, so a write that
/// escapes it shows up.
const BASE: u32 = 2 * PAGE as u32;
const CAPACITY: u32 = 8 * PAGE as u32;
const ERASED: u8 = 0xFF;
/// What the pages outside the slot hold: the running image, say.
const OUTSIDE: u8 = 0xA5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlashError {
    Injected,
}

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::Other
    }
}

/// NOR flash with `R`-byte reads and `W`-byte writes. Misuse panics, because
/// it is a bug in the slot rather than a condition the slot should handle.
struct StrictFlash<const R: usize, const W: usize> {
    data: Vec<u8>,
    /// Per `W`-byte word: written since its page was last erased.
    written: Vec<bool>,
    /// Fail the write call this many write calls from now, after writing
    /// nothing.
    fail_write_in: Option<usize>,
    writes: usize,
}

impl<const R: usize, const W: usize> StrictFlash<R, W> {
    fn new() -> Self {
        Self {
            data: vec![OUTSIDE; FLASH_LEN],
            written: vec![true; FLASH_LEN / W],
            fail_write_in: None,
            writes: 0,
        }
    }

    fn slot_bytes(&self) -> &[u8] {
        &self.data[BASE as usize..(BASE + CAPACITY) as usize]
    }

    fn outside_untouched(&self) -> bool {
        self.data[..BASE as usize].iter().all(|&b| b == OUTSIDE)
            && self.data[(BASE + CAPACITY) as usize..]
                .iter()
                .all(|&b| b == OUTSIDE)
    }
}

impl<const R: usize, const W: usize> ErrorType for StrictFlash<R, W> {
    type Error = FlashError;
}

impl<const R: usize, const W: usize> ReadNorFlash for StrictFlash<R, W> {
    const READ_SIZE: usize = R;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashError> {
        let at = offset as usize;
        assert_eq!(at % R, 0, "read at {at} is not on a {R}-byte word");
        assert_eq!(
            bytes.len() % R,
            0,
            "read of {} is not whole words",
            bytes.len()
        );
        bytes.copy_from_slice(&self.data[at..at + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        FLASH_LEN
    }
}

impl<const R: usize, const W: usize> NorFlash for StrictFlash<R, W> {
    const WRITE_SIZE: usize = W;
    const ERASE_SIZE: usize = PAGE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), FlashError> {
        let (from, to) = (from as usize, to as usize);
        assert!(from % PAGE == 0 && to % PAGE == 0 && from <= to && to <= FLASH_LEN);
        self.data[from..to].fill(ERASED);
        self.written[from / W..to / W].fill(false);
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashError> {
        if let Some(n) = self.fail_write_in.as_mut() {
            if *n == 0 {
                self.fail_write_in = None;
                return Err(FlashError::Injected);
            }
            *n -= 1;
        }
        self.writes += 1;
        let at = offset as usize;
        assert_eq!(at % W, 0, "write at {at} is not on a {W}-byte word");
        assert_eq!(
            bytes.len() % W,
            0,
            "write of {} is not whole words",
            bytes.len()
        );
        for word in at / W..(at + bytes.len()) / W {
            assert!(!self.written[word], "word at {} written twice", word * W);
            self.written[word] = true;
        }
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeError {
    Injected,
}

/// Records what the flash held when it was armed.
#[derive(Default)]
struct FakeBoot {
    armed_with: Option<Vec<u8>>,
    fail_next_arm: bool,
    confirmed: bool,
}

impl<const R: usize, const W: usize> Handshake<StrictFlash<R, W>> for FakeBoot {
    type Error = HandshakeError;

    fn arm(&mut self, flash: &mut StrictFlash<R, W>) -> Result<(), HandshakeError> {
        if std::mem::take(&mut self.fail_next_arm) {
            return Err(HandshakeError::Injected);
        }
        self.armed_with = Some(flash.slot_bytes().to_vec());
        Ok(())
    }

    fn confirm(&mut self, _: &mut StrictFlash<R, W>) -> Result<(), HandshakeError> {
        self.confirmed = true;
        Ok(())
    }

    fn running_state(&mut self, _: &mut StrictFlash<R, W>) -> Result<RunningState, HandshakeError> {
        Ok(if self.confirmed {
            RunningState::Confirmed
        } else {
            RunningState::Probation
        })
    }
}

type Slot<const R: usize, const W: usize> = FlashSlot<StrictFlash<R, W>, FakeBoot>;

fn slot<const R: usize, const W: usize>() -> Slot<R, W> {
    FlashSlot::new(StrictFlash::new(), FakeBoot::default(), BASE, CAPACITY).unwrap()
}

/// Stage `img` through a real `Updater` in `chunk`-byte pieces and finish.
fn stage_and_finish<const R: usize, const W: usize>(img: &[u8], chunk: usize) {
    let mut u = Updater::new(slot::<R, W>(), signer().ed_pubkey(), RUNNING);
    u.begin(&manifest_for(img)).unwrap();
    let mut at = 0;
    while at < img.len() {
        let end = (at + chunk).min(img.len());
        at = u.write_chunk(at as u32, &img[at..end]).unwrap() as usize;
    }
    u.finish().unwrap();
    assert!(u.is_armed());
    u.slot_mut().check_staged(img);
}

trait CheckStaged {
    fn check_staged(&mut self, img: &[u8]);
}

impl<const R: usize, const W: usize> CheckStaged for Slot<R, W> {
    /// The image reached flash at the slot's base, nothing outside the slot
    /// moved, and the bootloader was armed only once all of it was there.
    fn check_staged(&mut self, img: &[u8]) {
        let armed_with = self.handshake().armed_with.clone().expect("armed");
        assert_eq!(
            &armed_with[..img.len()],
            img,
            "armed before the image was in flash"
        );
        let (flash, boot) = std::mem::replace(self, slot()).release();
        assert_eq!(&flash.slot_bytes()[..img.len()], img);
        assert!(flash.outside_untouched());
        *self = FlashSlot::new(flash, boot, BASE, CAPACITY).unwrap();
    }
}

// --- layout ------------------------------------------------------------------

#[test]
fn a_region_off_the_page_grid_or_past_the_flash_is_refused() {
    let new = |base, cap| {
        FlashSlot::new(StrictFlash::<4, 4>::new(), FakeBoot::default(), base, cap).err()
    };
    assert_eq!(new(BASE, 0), Some(LayoutError::Empty));
    assert_eq!(new(BASE + 4, CAPACITY), Some(LayoutError::BaseNotOnPage));
    assert_eq!(
        new(BASE, CAPACITY + 4),
        Some(LayoutError::CapacityNotWholePages)
    );
    assert_eq!(
        new(FLASH_LEN as u32 - PAGE as u32, 2 * PAGE as u32),
        Some(LayoutError::PastEndOfFlash)
    );
    assert_eq!(
        new(u32::MAX - 63, PAGE as u32),
        Some(LayoutError::PastEndOfFlash)
    );
    assert_eq!(new(0, FLASH_LEN as u32), None);
}

#[test]
fn a_word_wider_than_the_tail_buffer_is_refused() {
    let r = FlashSlot::new(
        StrictFlash::<4, 32>::new(),
        FakeBoot::default(),
        BASE,
        CAPACITY,
    );
    assert_eq!(r.err(), Some(LayoutError::WordTooWide));
}

#[test]
fn the_slot_reports_its_region_and_the_flash_page() {
    let s = slot::<4, 4>();
    assert_eq!(s.capacity(), CAPACITY);
    assert_eq!(s.erase_size(), PAGE as u32);
}

// --- bounds ------------------------------------------------------------------

#[test]
fn nothing_outside_the_slot_is_erased_written_or_read() {
    let mut s = slot::<4, 4>();
    assert_eq!(
        s.erase(CAPACITY - PAGE as u32, 2 * PAGE as u32),
        Err(FlashSlotError::OutOfRange)
    );
    assert_eq!(
        s.erase(u32::MAX - 63, PAGE as u32),
        Err(FlashSlotError::OutOfRange)
    );
    s.erase(0, CAPACITY).unwrap();
    assert_eq!(
        s.write(CAPACITY - 4, &[0; 8]),
        Err(FlashSlotError::OutOfRange)
    );
    assert_eq!(
        s.write(u32::MAX - 3, &[0; 8]),
        Err(FlashSlotError::OutOfRange)
    );
    assert_eq!(
        s.read(CAPACITY - 4, &mut [0; 8]),
        Err(FlashSlotError::OutOfRange)
    );
    let (flash, _) = s.release();
    assert!(flash.outside_untouched());
}

#[test]
fn erase_and_write_land_at_the_slot_base() {
    let mut s = slot::<4, 4>();
    s.erase(0, PAGE as u32).unwrap();
    s.write(0, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let (flash, _) = s.release();
    assert_eq!(
        &flash.data[BASE as usize..BASE as usize + 8],
        &[1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert!(
        flash.data[BASE as usize + 8..(BASE as usize + PAGE)]
            .iter()
            .all(|&b| b == ERASED)
    );
    assert!(flash.outside_untouched());
}

// --- words -------------------------------------------------------------------

#[test]
fn chunks_that_end_mid_word_stage_the_whole_image() {
    let img = image(301);
    for chunk in [1, 2, 3, 5, 7, 64, 100, 301] {
        stage_and_finish::<4, 4>(&img, chunk);
    }
}

#[test]
fn an_eight_byte_word_and_word_sized_reads_stage_the_whole_image() {
    let img = image(301);
    for chunk in [1, 3, 9, 13, 301] {
        stage_and_finish::<8, 8>(&img, chunk);
    }
}

#[test]
fn bytes_still_in_ram_read_back_before_they_reach_flash() {
    let mut s = slot::<4, 4>();
    s.erase(0, PAGE as u32).unwrap();
    s.write(0, &[1, 2, 3, 4, 5, 6]).unwrap();
    s.write(6, &[7]).unwrap();
    let mut buf = [0; 7];
    s.read(0, &mut buf).unwrap();
    assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7]);
    let mut buf = [0; 3];
    s.read(3, &mut buf).unwrap();
    assert_eq!(buf, [4, 5, 6]);
    let mut buf = [0; 2];
    s.read(5, &mut buf).unwrap();
    assert_eq!(buf, [6, 7]);
}

#[test]
fn an_unaligned_read_of_flash_reads_only_whole_words() {
    let img = image(64);
    let mut s = slot::<4, 4>();
    s.erase(0, PAGE as u32).unwrap();
    s.write(0, &img).unwrap();
    for (at, len) in [(0, 64), (1, 3), (3, 1), (3, 6), (5, 50), (63, 1)] {
        let mut buf = vec![0; len];
        s.read(at as u32, &mut buf).unwrap();
        assert_eq!(buf, &img[at..at + len], "read({at}, {len})");
    }
}

#[test]
fn a_resent_last_chunk_that_ends_mid_word_is_accepted() {
    let img = image(10);
    let mut u = Updater::new(slot::<4, 4>(), signer().ed_pubkey(), RUNNING);
    u.begin(&manifest_for(&img)).unwrap();
    assert_eq!(u.write_chunk(0, &img[..7]).unwrap(), 7);
    assert_eq!(
        u.write_chunk(0, &img[..7]).unwrap(),
        7,
        "a re-send is a no-op"
    );
    assert_eq!(u.write_chunk(7, &img[7..]).unwrap(), 10);
    u.finish().unwrap();
    u.slot_mut().check_staged(&img);
}

#[test]
fn a_write_that_neither_continues_the_staged_bytes_nor_starts_a_word_is_refused() {
    let mut s = slot::<4, 4>();
    s.erase(0, PAGE as u32).unwrap();
    s.write(0, &[1, 2, 3]).unwrap();
    assert_eq!(s.write(5, &[9]), Err(FlashSlotError::Misaligned));
}

// --- failures ----------------------------------------------------------------

#[test]
fn a_failed_flash_write_resumes_from_the_page_without_a_double_write() {
    let img = image(301);
    let mut u = Updater::new(slot::<4, 4>(), signer().ed_pubkey(), RUNNING);
    u.begin(&manifest_for(&img)).unwrap();
    let mut at = 0;
    let mut failed = false;
    while at < img.len() {
        if at > 130 && !failed {
            // The next chunk's flash write fails.
            let (mut flash, boot) = std::mem::replace(u.slot_mut(), slot()).release();
            flash.fail_write_in = Some(0);
            *u.slot_mut() = FlashSlot::new(flash, boot, BASE, CAPACITY).unwrap();
            let end = (at + 7).min(img.len());
            assert!(u.write_chunk(at as u32, &img[at..end]).is_err());
            failed = true;
            at = u.staged().unwrap().1 as usize;
            continue;
        }
        let end = (at + 7).min(img.len());
        at = u.write_chunk(at as u32, &img[at..end]).unwrap() as usize;
    }
    assert!(failed);
    u.finish().unwrap();
    u.slot_mut().check_staged(&img);
}

#[test]
fn a_failed_arm_retries_without_writing_the_last_word_twice() {
    let img = image(10);
    let mut u = Updater::new(slot::<4, 4>(), signer().ed_pubkey(), RUNNING);
    u.begin(&manifest_for(&img)).unwrap();
    u.write_chunk(0, &img).unwrap();
    let (flash, mut boot) = std::mem::replace(u.slot_mut(), slot()).release();
    boot.fail_next_arm = true;
    *u.slot_mut() = FlashSlot::new(flash, boot, BASE, CAPACITY).unwrap();
    assert!(matches!(
        u.finish(),
        Err(crate::UpdateError::Slot(FlashSlotError::Handshake(
            HandshakeError::Injected
        )))
    ));
    u.finish().unwrap();
    u.slot_mut().check_staged(&img);
}

#[test]
fn confirm_and_running_state_go_to_the_handshake() {
    let mut s = slot::<4, 4>();
    assert_eq!(s.running_state(), Ok(RunningState::Probation));
    s.confirm().unwrap();
    assert_eq!(s.running_state(), Ok(RunningState::Confirmed));
}
