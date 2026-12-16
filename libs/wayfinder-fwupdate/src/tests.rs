//! The updater's contract, against an in-memory slot that behaves like NOR
//! flash: a write needs erased bytes, and every erase is counted.

use sha2::Digest;
use sha2::Sha512;
use wayfinder_auth::Keypair;

use crate::BoardId;
use crate::BuildId;
use crate::FirmwareManifest;
use crate::FirmwareSlot;
use crate::MANIFEST_FORMAT;
use crate::Rejection;
use crate::RunningImage;
use crate::RunningState;
use crate::UpdateError;
use crate::Updater;
use crate::manifest::SIGNED_BYTES_MAX;
use crate::signing_key_from_hex;

const PAGE: u32 = 64;
const CAPACITY: u32 = 16 * PAGE;
const ERASED: u8 = 0xFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotError {
    /// The in-memory slot was asked to write a byte it had not erased.
    NotErased,
    /// Outside the slot.
    OutOfRange,
    /// A failure the test injected.
    Injected,
}

pub(crate) struct MemSlot {
    data: Vec<u8>,
    erase_size: u32,
    /// How many times each page has been erased.
    erases: Vec<u32>,
    /// Fail the next write after writing this many of its bytes.
    fail_next_write_after: Option<usize>,
    fail_next_read: bool,
    /// Fail the next erase without erasing anything.
    fail_next_erase: bool,
    /// Fail the next arm without arming.
    fail_next_arm: bool,
    /// Fail the next running-state read.
    fail_next_state: bool,
    armed: bool,
    pub(crate) state: RunningState,
}

impl MemSlot {
    pub(crate) fn new() -> Self {
        Self::with_capacity(CAPACITY)
    }

    /// A slot of `capacity` bytes, which need not be a whole number of pages.
    fn with_capacity(capacity: u32) -> Self {
        Self {
            // Not erased: whatever an earlier image left behind.
            data: vec![0x5A; capacity as usize],
            erase_size: PAGE,
            erases: vec![0; capacity.div_ceil(PAGE) as usize],
            fail_next_write_after: None,
            fail_next_read: false,
            fail_next_erase: false,
            fail_next_arm: false,
            fail_next_state: false,
            armed: false,
            // A board's normal state. Staging is refused on probation, so the
            // tests that want it set it.
            state: RunningState::Confirmed,
        }
    }

    fn erased_pages(&self) -> usize {
        self.erases.iter().filter(|&&n| n > 0).count()
    }
}

impl FirmwareSlot for MemSlot {
    type Error = SlotError;

    fn capacity(&self) -> u32 {
        self.data.len() as u32
    }

    fn erase_size(&self) -> u32 {
        self.erase_size
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), SlotError> {
        assert_eq!(offset % self.erase_size, 0, "erase must start on a page");
        if std::mem::take(&mut self.fail_next_erase) {
            return Err(SlotError::Injected);
        }
        let end = offset.checked_add(len).ok_or(SlotError::OutOfRange)?;
        if end > self.capacity() {
            return Err(SlotError::OutOfRange);
        }
        assert!(
            len.is_multiple_of(self.erase_size) || end == self.capacity(),
            "erase must end on a page or at capacity"
        );
        self.data[offset as usize..end as usize].fill(ERASED);
        for page in offset / self.erase_size..end.div_ceil(self.erase_size) {
            self.erases[page as usize] += 1;
        }
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), SlotError> {
        let start = offset as usize;
        let end = start + bytes.len();
        if end > self.data.len() {
            return Err(SlotError::OutOfRange);
        }
        let limit = self.fail_next_write_after.take();
        for (i, &b) in bytes.iter().enumerate() {
            if limit == Some(i) {
                return Err(SlotError::Injected);
            }
            if self.data[start + i] != ERASED {
                return Err(SlotError::NotErased);
            }
            self.data[start + i] = b;
        }
        Ok(())
    }

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), SlotError> {
        if std::mem::take(&mut self.fail_next_read) {
            return Err(SlotError::Injected);
        }
        let start = offset as usize;
        let end = start + buf.len();
        if end > self.data.len() {
            return Err(SlotError::OutOfRange);
        }
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn arm(&mut self) -> Result<(), SlotError> {
        if std::mem::take(&mut self.fail_next_arm) {
            return Err(SlotError::Injected);
        }
        self.armed = true;
        Ok(())
    }

    fn confirm(&mut self) -> Result<(), SlotError> {
        self.state = RunningState::Confirmed;
        Ok(())
    }

    fn running_state(&mut self) -> Result<RunningState, SlotError> {
        if std::mem::take(&mut self.fail_next_state) {
            return Err(SlotError::Injected);
        }
        Ok(self.state)
    }
}

pub(crate) fn signer() -> Keypair {
    Keypair::from_seed(&[0x11; 32])
}

pub(crate) fn image(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

/// Board ids belong to the integrator's firmware, not to this crate: the
/// tests pick their own, the way a board binary would.
const THIS_BOARD: BoardId = BoardId::new(0x5744_0001);
pub(crate) const OTHER_BOARD: BoardId = BoardId::new(0x5744_0002);

pub(crate) const RUNNING: RunningImage = RunningImage {
    board: THIS_BOARD,
    security_version: 3,
};

pub(crate) fn manifest_for(img: &[u8]) -> FirmwareManifest {
    let mut m = FirmwareManifest {
        format: MANIFEST_FORMAT,
        board: THIS_BOARD,
        image_len: img.len() as u32,
        image_sha512: Sha512::digest(img).into(),
        build: BuildId {
            version: "v0.4.0-12-g35dcaee".try_into().unwrap(),
            commit: "35dcaee".try_into().unwrap(),
            dirty: false,
        },
        security_version: RUNNING.security_version,
        signature: [0; 64],
    };
    m.sign(&signer());
    m
}

fn updater() -> Updater<MemSlot> {
    Updater::new(MemSlot::new(), signer().ed_pubkey(), RUNNING)
}

/// Stage `img` in `chunk`-byte pieces from wherever the session stands.
fn stage(u: &mut Updater<MemSlot>, img: &[u8], chunk: usize) {
    let mut at = u.staged().unwrap().1 as usize;
    while at < img.len() {
        let end = (at + chunk).min(img.len());
        at = u.write_chunk(at as u32, &img[at..end]).unwrap() as usize;
    }
}

fn rejected<T: std::fmt::Debug>(r: Result<T, UpdateError<SlotError>>) -> Rejection {
    match r {
        Err(UpdateError::Rejected(why)) => why,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

// --- the manifest ---------------------------------------------------------

#[test]
fn a_signed_manifest_verifies_under_its_key_only() {
    let m = manifest_for(&image(100));
    assert!(m.verify(&signer().ed_pubkey()));
    assert!(!m.verify(&Keypair::from_seed(&[0x22; 32]).ed_pubkey()));
}

/// Every field but the signature is covered: changing any one of them breaks
/// the signature.
#[test]
fn every_field_is_inside_the_signature() {
    let key = signer().ed_pubkey();
    let base = manifest_for(&image(100));
    let tampers: [fn(&mut FirmwareManifest); 8] = [
        |m| m.format = 2,
        |m| m.board = OTHER_BOARD,
        |m| m.image_len += 1,
        |m| m.image_sha512[63] ^= 1,
        |m| m.build.version.push('x').unwrap(),
        |m| m.build.commit.push('0').unwrap(),
        |m| m.build.dirty = true,
        |m| m.security_version += 1,
    ];
    for (i, tamper) in tampers.iter().enumerate() {
        let mut m = base.clone();
        tamper(&mut m);
        assert!(!m.verify(&key), "tamper {i} still verified");
    }
}

/// The two strings are length-prefixed, so moving a byte from one to the
/// other changes what is signed.
#[test]
fn the_signed_bytes_do_not_let_one_string_bleed_into_the_next() {
    let mut a = manifest_for(&image(10));
    a.build.version = "v1a".try_into().unwrap();
    a.build.commit = "bc".try_into().unwrap();
    let mut b = a.clone();
    b.build.version = "v1".try_into().unwrap();
    b.build.commit = "abc".try_into().unwrap();

    let (mut x, mut y) = ([0; SIGNED_BYTES_MAX], [0; SIGNED_BYTES_MAX]);
    let (nx, ny) = (a.signed_bytes(&mut x), b.signed_bytes(&mut y));
    assert_ne!(x[..nx], y[..ny]);
}

/// The longest manifest fits the bound the buffer is sized by.
#[test]
fn the_longest_manifest_fits_its_buffer() {
    let mut m = manifest_for(&image(10));
    m.build.version = "v"
        .repeat(crate::manifest::MAX_VERSION_LEN)
        .as_str()
        .try_into()
        .unwrap();
    m.build.commit = "c"
        .repeat(crate::manifest::MAX_COMMIT_LEN)
        .as_str()
        .try_into()
        .unwrap();
    let mut out = [0; SIGNED_BYTES_MAX];
    assert_eq!(m.signed_bytes(&mut out), SIGNED_BYTES_MAX);
}

/// The whole id is signed, not only its low byte: an integrator may number
/// its boards however it likes.
#[test]
fn every_byte_of_the_board_id_is_inside_the_signature() {
    let key = signer().ed_pubkey();
    let base = manifest_for(&image(100));
    for shift in [0, 8, 16, 24] {
        let mut m = base.clone();
        m.board = BoardId::new(m.board.get() ^ (1 << shift));
        assert!(!m.verify(&key), "bit {shift} of the board id is unsigned");
    }
}

// --- Begin ----------------------------------------------------------------

#[test]
fn begin_opens_a_session_and_erases_nothing() {
    let mut u = updater();
    let m = manifest_for(&image(300));
    assert_eq!(u.begin(&m).unwrap(), 0);
    assert_eq!(u.staged(), Some((&m, 0)));
    assert_eq!(u.slot().erased_pages(), 0, "Begin must not erase (§3.3)");
}

#[test]
fn begin_refuses_a_bad_signature() {
    let mut u = updater();
    let mut m = manifest_for(&image(300));
    m.signature[0] ^= 1;
    assert_eq!(rejected(u.begin(&m)), Rejection::BadSignature);
    assert_eq!(u.staged(), None);
}

/// A manifest signed by any other key is refused, however well-formed.
#[test]
fn begin_refuses_a_manifest_signed_by_another_key() {
    let mut u = updater();
    let mut m = manifest_for(&image(300));
    m.sign(&Keypair::from_seed(&[0x33; 32]));
    assert_eq!(rejected(u.begin(&m)), Rejection::BadSignature);
}

#[test]
fn begin_refuses_an_unknown_format_even_when_signed() {
    let mut u = updater();
    let mut m = manifest_for(&image(300));
    m.format = 2;
    m.sign(&signer());
    assert_eq!(
        rejected(u.begin(&m)),
        Rejection::UnknownFormat { format: 2 }
    );
}

/// The likeliest operator mistake: the DK's image pushed to a dongle.
#[test]
fn begin_refuses_another_boards_image() {
    let mut u = updater();
    let mut m = manifest_for(&image(300));
    m.board = OTHER_BOARD;
    m.sign(&signer());
    assert_eq!(
        rejected(u.begin(&m)),
        Rejection::WrongBoard {
            manifest: OTHER_BOARD
        }
    );
}

#[test]
fn begin_refuses_an_image_below_the_running_security_version() {
    let mut u = updater();
    let mut m = manifest_for(&image(300));
    m.security_version = RUNNING.security_version - 1;
    m.sign(&signer());
    assert_eq!(
        rejected(u.begin(&m)),
        Rejection::Downgrade {
            floor: 3,
            manifest: 2
        }
    );
}

/// Equal is allowed, so rolling back between two builds at the same level
/// still works (§3.5).
#[test]
fn begin_accepts_an_equal_or_higher_security_version() {
    for level in [RUNNING.security_version, RUNNING.security_version + 1] {
        let mut u = updater();
        let mut m = manifest_for(&image(300));
        m.security_version = level;
        m.sign(&signer());
        assert_eq!(u.begin(&m).unwrap(), 0);
    }
}

#[test]
fn begin_refuses_an_image_larger_than_the_slot() {
    let mut u = updater();
    let mut m = manifest_for(&image(300));
    m.image_len = CAPACITY + 1;
    m.sign(&signer());
    assert_eq!(
        rejected(u.begin(&m)),
        Rejection::TooLarge {
            capacity: CAPACITY,
            image_len: CAPACITY + 1
        }
    );
}

#[test]
fn begin_accepts_an_image_exactly_the_size_of_the_slot() {
    let img = image(CAPACITY as usize);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    stage(&mut u, &img, 200);
    u.finish().unwrap();
    assert!(u.slot().armed);
}

#[test]
fn begin_refuses_an_empty_image() {
    let mut u = updater();
    let m = manifest_for(&[]);
    assert_eq!(rejected(u.begin(&m)), Rejection::EmptyImage);
}

/// Begin again with the same manifest is the resume path: it reports where
/// to continue, and keeps what was staged.
#[test]
fn begin_is_idempotent_for_the_same_manifest() {
    let img = image(300);
    let m = manifest_for(&img);
    let mut u = updater();
    u.begin(&m).unwrap();
    u.write_chunk(0, &img[..100]).unwrap();

    assert_eq!(u.begin(&m).unwrap(), 100);
    stage(&mut u, &img, 64);
    u.finish().unwrap();
    assert!(u.is_armed());
}

#[test]
fn begin_with_a_different_manifest_restarts_from_zero() {
    let (a, b) = (image(300), image(200));
    let mut u = updater();
    u.begin(&manifest_for(&a)).unwrap();
    u.write_chunk(0, &a[..100]).unwrap();

    let mb = manifest_for(&b);
    assert_eq!(u.begin(&mb).unwrap(), 0);
    stage(&mut u, &b, 50);
    u.finish().unwrap();
    assert!(
        u.is_armed(),
        "the second image must stage over the first's pages"
    );
}

/// Anyone who can reach the port can send a bad manifest; doing so must not
/// destroy an operator's half-finished transfer.
#[test]
fn a_refused_begin_leaves_the_open_session_alone() {
    let img = image(300);
    let m = manifest_for(&img);
    let mut u = updater();
    u.begin(&m).unwrap();
    u.write_chunk(0, &img[..100]).unwrap();

    let mut bad = manifest_for(&image(50));
    bad.signature = [0; 64];
    assert_eq!(rejected(u.begin(&bad)), Rejection::BadSignature);

    assert_eq!(u.staged(), Some((&m, 100)));
    assert_eq!(u.last_rejection(), Some(Rejection::BadSignature));
}

// --- WriteFirmwareChunk ---------------------------------------------------

#[test]
fn a_chunk_before_begin_is_refused() {
    let mut u = updater();
    assert_eq!(
        rejected(u.write_chunk(0, &[1, 2, 3])),
        Rejection::NotStaging
    );
}

#[test]
fn chunks_must_arrive_in_order() {
    let img = image(300);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    assert_eq!(
        rejected(u.write_chunk(10, &img[10..20])),
        Rejection::OutOfOrder { expected: 0 }
    );
    assert_eq!(u.write_chunk(0, &img[..100]).unwrap(), 100);
    assert_eq!(
        rejected(u.write_chunk(150, &img[150..200])),
        Rejection::OutOfOrder { expected: 100 }
    );
    assert_eq!(
        rejected(u.write_chunk(50, &img[50..120])),
        Rejection::OutOfOrder { expected: 100 }
    );
}

/// A reply lost on the way back makes the client re-send the chunk it already
/// delivered; that must be a no-op, not a failure.
#[test]
fn re_sending_the_last_chunk_is_a_no_op() {
    let img = image(300);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    u.write_chunk(0, &img[..64]).unwrap();
    u.write_chunk(64, &img[64..128]).unwrap();

    assert_eq!(u.write_chunk(64, &img[64..128]).unwrap(), 128);
    stage(&mut u, &img, 64);
    u.finish().unwrap();
}

#[test]
fn re_sending_the_last_chunk_with_other_bytes_is_refused() {
    let img = image(300);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    u.write_chunk(0, &img[..128]).unwrap();

    let mut other = img[64..128].to_vec();
    other[3] ^= 0xFF;
    assert_eq!(
        rejected(u.write_chunk(64, &other)),
        Rejection::OutOfOrder { expected: 128 }
    );
}

#[test]
fn a_chunk_past_the_image_is_refused() {
    let img = image(100);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    u.write_chunk(0, &img[..90]).unwrap();
    assert_eq!(rejected(u.write_chunk(90, &[0; 11])), Rejection::PastEnd);
    assert_eq!(u.staged().unwrap().1, 90);
}

#[test]
fn an_empty_chunk_changes_nothing() {
    let img = image(100);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    assert_eq!(u.write_chunk(0, &[]).unwrap(), 0);
    assert_eq!(u.slot().erased_pages(), 0);
}

/// Pages are erased as the writes reach them, each once, and never past the
/// last page the image touches.
#[test]
fn pages_are_erased_lazily_and_once() {
    let img = image(5 * PAGE as usize + 10);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();

    u.write_chunk(0, &img[..10]).unwrap();
    assert_eq!(u.slot().erased_pages(), 1);
    u.write_chunk(10, &img[10..PAGE as usize + 1]).unwrap();
    assert_eq!(u.slot().erased_pages(), 2);

    stage(&mut u, &img, 37);
    assert_eq!(u.slot().erased_pages(), 6);
    assert!(
        u.slot().erases.iter().all(|&n| n <= 1),
        "{:?}",
        u.slot().erases
    );
}

/// A write that fails part-way leaves bytes in flash that cannot be written
/// again without an erase. The session steps back to the start of that page,
/// re-erases it, and the transfer resumes from there to a correct image.
#[test]
fn a_failed_write_resumes_from_the_start_of_its_page() {
    let img = image(4 * PAGE as usize);
    let m = manifest_for(&img);
    let mut u = updater();
    u.begin(&m).unwrap();
    u.write_chunk(0, &img[..100]).unwrap();

    u.slot_mut().fail_next_write_after = Some(10);
    assert_eq!(
        u.write_chunk(100, &img[100..200]),
        Err(UpdateError::Slot(SlotError::Injected))
    );
    let resume = u.begin(&m).unwrap();
    assert_eq!(resume, PAGE, "back to the start of the page the write hit");

    stage(&mut u, &img, 100);
    u.finish().unwrap();
    assert!(u.is_armed());
}

/// An erase that fails leaves the staged bytes as they were: the session
/// survives, nothing already staged is lost or erased again, and the transfer
/// resumes to a matching digest.
#[test]
fn a_failed_erase_keeps_the_session_and_resumes() {
    let img = image(4 * PAGE as usize);
    let m = manifest_for(&img);
    let mut u = updater();
    u.begin(&m).unwrap();
    u.write_chunk(0, &img[..PAGE as usize]).unwrap();

    u.slot_mut().fail_next_erase = true;
    let next = PAGE as usize..PAGE as usize + 10;
    assert_eq!(
        u.write_chunk(PAGE, &img[next.clone()]),
        Err(UpdateError::Slot(SlotError::Injected))
    );
    assert_eq!(u.staged().unwrap().1, PAGE, "staged length unchanged");
    assert_eq!(&u.slot().data[..PAGE as usize], &img[..PAGE as usize]);
    assert_eq!(u.begin(&m).unwrap(), PAGE);

    stage(&mut u, &img, 50);
    assert!(
        u.slot().erases.iter().all(|&n| n <= 1),
        "{:?}",
        u.slot().erases
    );
    u.finish().unwrap();
    assert!(u.is_armed());
}

/// A slot whose capacity is not a whole number of pages ends in a short page.
/// An image reaching into it gets that short erase, and nothing past the
/// slot.
#[test]
fn an_image_reaching_a_short_last_page_stages_and_arms() {
    let capacity = 4 * PAGE + PAGE / 2;
    let img = image(capacity as usize - 5);
    let mut u = Updater::new(
        MemSlot::with_capacity(capacity),
        signer().ed_pubkey(),
        RUNNING,
    );
    u.begin(&manifest_for(&img)).unwrap();
    stage(&mut u, &img, 45);
    assert_eq!(u.slot().erases, vec![1; 5]);

    u.finish().unwrap();
    assert!(u.is_armed());
    assert_eq!(&u.slot().data[..img.len()], &img[..]);
}

// --- FinishFirmwareUpdate -------------------------------------------------

#[test]
fn finish_before_every_byte_is_staged_is_refused() {
    let img = image(300);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    u.write_chunk(0, &img[..299]).unwrap();
    assert_eq!(
        rejected(u.finish()),
        Rejection::Incomplete { staged_len: 299 }
    );
    assert!(!u.slot().armed);
}

#[test]
fn finish_without_a_session_is_refused() {
    let mut u = updater();
    assert_eq!(rejected(u.finish()), Rejection::NotStaging);
}

#[test]
fn finish_arms_an_image_whose_digest_matches() {
    let img = image(5 * PAGE as usize - 3);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    stage(&mut u, &img, 41);
    u.finish().unwrap();

    assert!(u.slot().armed);
    assert!(u.is_armed());
    assert_eq!(&u.slot().data[..img.len()], &img[..]);
}

/// The manifest is signed, but the bytes are not: what arrived must hash to
/// what was signed, or nothing is armed and the session is closed.
#[test]
fn finish_refuses_bytes_that_do_not_match_the_signed_digest() {
    let img = image(300);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    let mut wrong = img.clone();
    wrong[200] ^= 1;
    stage(&mut u, &wrong, 64);

    assert_eq!(rejected(u.finish()), Rejection::DigestMismatch);
    assert!(!u.slot().armed);
    assert_eq!(u.staged(), None);
    assert_eq!(u.last_rejection(), Some(Rejection::DigestMismatch));
}

/// A read failure while hashing is the slot's fault, not the image's: the
/// session stays open so `Finish` can be retried.
#[test]
fn a_read_failure_at_finish_keeps_the_session() {
    let img = image(300);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    stage(&mut u, &img, 64);

    u.slot_mut().fail_next_read = true;
    assert_eq!(u.finish(), Err(UpdateError::Slot(SlotError::Injected)));
    assert_eq!(u.staged().unwrap().1, 300);
    u.finish().unwrap();
    assert!(u.is_armed());
}

/// A bootloader that fails to arm is the slot's fault: the session stays
/// open, nothing is reported armed, and `Finish` again arms.
#[test]
fn a_failed_arm_keeps_the_session() {
    let img = image(300);
    let mut u = updater();
    u.begin(&manifest_for(&img)).unwrap();
    stage(&mut u, &img, 64);

    u.slot_mut().fail_next_arm = true;
    assert_eq!(u.finish(), Err(UpdateError::Slot(SlotError::Injected)));
    assert!(!u.is_armed());
    assert!(!u.slot().armed);
    assert_eq!(u.staged().unwrap().1, 300);

    u.finish().unwrap();
    assert!(u.is_armed());
    assert!(u.slot().armed);
}

/// Once armed, the node is about to reset into the staged image. Writing over
/// it, or opening another session, would boot a half-written image.
#[test]
fn nothing_is_staged_over_an_armed_image() {
    let img = image(300);
    let m = manifest_for(&img);
    let mut u = updater();
    u.begin(&m).unwrap();
    stage(&mut u, &img, 64);
    u.finish().unwrap();

    assert_eq!(rejected(u.begin(&m)), Rejection::Armed);
    assert_eq!(
        rejected(u.begin(&manifest_for(&image(10)))),
        Rejection::Armed
    );
    assert_eq!(rejected(u.write_chunk(300, &[1])), Rejection::Armed);
    assert_eq!(rejected(u.finish()), Rejection::Armed);
}

// --- the running image ----------------------------------------------------

#[test]
fn confirm_ends_probation() {
    let mut u = updater();
    u.slot_mut().state = RunningState::Probation;
    assert_eq!(u.running_state(), Ok(RunningState::Probation));
    u.confirm().unwrap();
    assert_eq!(u.running_state(), Ok(RunningState::Confirmed));
}

/// On probation, the staging slot holds the *previous* image: it is what the
/// bootloader swaps back if this one resets before confirming. Staging over
/// it destroys the only rollback, and the bootloader, still mid-swap, then
/// "reverts" whatever the slot holds. On the nRF52840 DK that bricked the
/// board until it was re-flashed over SWD (#323). So `Begin` is refused, and
/// nothing is erased, until the running image confirms itself.
#[test]
fn begin_is_refused_while_the_running_image_is_on_probation() {
    let img = image(300);
    let mut u = updater();
    u.slot_mut().state = RunningState::Probation;

    assert_eq!(
        rejected(u.begin(&manifest_for(&img))),
        Rejection::OnProbation
    );
    assert!(u.staged().is_none());
    assert_eq!(u.slot().erased_pages(), 0);
    // An operator's attempt, unlike a refusal while armed: status says why.
    assert_eq!(u.last_rejection(), Some(Rejection::OnProbation));
}

/// Once the image confirms itself the slot is free to stage into again.
#[test]
fn begin_is_accepted_once_the_running_image_confirms() {
    let img = image(300);
    let m = manifest_for(&img);
    let mut u = updater();
    u.slot_mut().state = RunningState::Probation;
    assert_eq!(rejected(u.begin(&m)), Rejection::OnProbation);

    u.confirm().unwrap();
    assert_eq!(u.begin(&m), Ok(0));
    stage(&mut u, &img, 64);
    u.finish().unwrap();
    assert!(u.slot().armed);
}

/// A slot that cannot say whether the image is confirmed cannot be staged
/// into: the failure is the slot's, and nothing is erased.
#[test]
fn begin_fails_when_the_running_state_cannot_be_read() {
    let mut u = updater();
    u.slot_mut().fail_next_state = true;
    assert_eq!(
        u.begin(&manifest_for(&image(300))),
        Err(UpdateError::Slot(SlotError::Injected))
    );
    assert!(u.staged().is_none());
    assert_eq!(u.slot().erased_pages(), 0);
}

#[test]
fn a_signing_key_parses_from_64_hex_digits_in_either_case() {
    let lower = "00ff10ab".repeat(8);
    let key = signing_key_from_hex(&lower).unwrap();
    assert_eq!(key[..4], [0x00, 0xFF, 0x10, 0xAB]);
    assert_eq!(signing_key_from_hex(&lower.to_uppercase()), Some(key));
}

#[test]
fn a_signing_key_of_the_wrong_length_or_alphabet_is_refused() {
    assert_eq!(signing_key_from_hex(&"ab".repeat(31)), None);
    assert_eq!(signing_key_from_hex(&"ab".repeat(33)), None);
    assert_eq!(
        signing_key_from_hex(&format!("{}zz", "ab".repeat(31))),
        None
    );
    assert_eq!(signing_key_from_hex(""), None);
}
