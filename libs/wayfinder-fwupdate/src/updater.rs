//! The staging state machine (design 31 §3.3 and §3.4).

use crate::manifest::BoardId;
use crate::manifest::FirmwareManifest;
use crate::slot::FirmwareSlot;
use crate::slot::RunningState;

/// What the running image says about itself: the facts `Begin` judges a
/// manifest against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningImage {
    /// The board this image runs on.
    pub board: BoardId,
    /// This image's own anti-rollback level, baked in at build time.
    pub security_version: u32,
}

/// Why a request was refused. Carries no slot error, so it is `Copy` and can
/// be kept for status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// The manifest names a format this build does not read.
    UnknownFormat {
        /// The format it named.
        format: u8,
    },
    /// The manifest's signature does not verify under this image's firmware
    /// signing key.
    BadSignature,
    /// The image is for another board.
    WrongBoard {
        /// The board it is for.
        manifest: BoardId,
    },
    /// The image is below the running image's anti-rollback level.
    Downgrade {
        /// The running image's level.
        floor: u32,
        /// The manifest's.
        manifest: u32,
    },
    /// The manifest names an empty image.
    EmptyImage,
    /// The image is larger than the staging slot.
    TooLarge {
        /// The slot's capacity in bytes.
        capacity: u32,
        /// The manifest's `image_len`.
        image_len: u32,
    },
    /// No staging session is open: `Begin` first.
    NotStaging,
    /// An image is armed and the node is about to reset into it. Nothing may
    /// be staged over it.
    Armed,
    /// A chunk did not start where the staged bytes end.
    OutOfOrder {
        /// Where the next chunk must start.
        expected: u32,
    },
    /// A chunk would run past the manifest's `image_len`.
    PastEnd,
    /// `Finish` arrived before every byte was staged.
    Incomplete {
        /// Bytes staged so far.
        staged_len: u32,
    },
    /// The staged bytes do not hash to the manifest's digest. The session is
    /// closed; `Begin` again to retry.
    DigestMismatch,
}

/// Why an [`Updater`] call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError<E> {
    /// The request was refused; nothing was written.
    Rejected(Rejection),
    /// The slot failed underneath an accepted request.
    Slot(E),
}

/// The staging state machine: `Idle → Staging → Armed`.
///
/// Held in RAM only. A reset mid-transfer loses the session, and the bytes
/// already in the slot are not trusted across it (design 31 §3.4).
pub struct Updater<S: FirmwareSlot> {
    slot: S,
    signing_key: [u8; 32],
    running: RunningImage,
}

impl<S: FirmwareSlot> Updater<S> {
    /// An idle updater over `slot`, accepting manifests signed by
    /// `signing_key` for the image described by `running`.
    pub fn new(slot: S, signing_key: [u8; 32], running: RunningImage) -> Self {
        Self {
            slot,
            signing_key,
            running,
        }
    }

    /// `BeginFirmwareUpdate`: open a staging session for `manifest`; returns
    /// the staged length to continue from.
    pub fn begin(&mut self, manifest: &FirmwareManifest) -> Result<u32, UpdateError<S::Error>> {
        let _ = manifest;
        todo!()
    }

    /// `WriteFirmwareChunk`: stage `bytes` at `offset`; returns the new
    /// staged length.
    pub fn write_chunk(&mut self, offset: u32, bytes: &[u8]) -> Result<u32, UpdateError<S::Error>> {
        let _ = (offset, bytes);
        todo!()
    }

    /// `FinishFirmwareUpdate`: check the staged image's digest and arm the
    /// bootloader.
    pub fn finish(&mut self) -> Result<(), UpdateError<S::Error>> {
        todo!()
    }

    /// The open session's manifest and staged length, if one is open.
    pub fn staged(&self) -> Option<(&FirmwareManifest, u32)> {
        todo!()
    }

    /// Whether an image is armed for the next reset.
    pub fn is_armed(&self) -> bool {
        todo!()
    }

    /// The last refused `Begin` or `Finish`, for status.
    pub fn last_rejection(&self) -> Option<Rejection> {
        todo!()
    }

    /// Confirm the running image, ending its probation.
    pub fn confirm(&mut self) -> Result<(), S::Error> {
        todo!()
    }

    /// Whether the running image is confirmed or on probation.
    pub fn running_state(&mut self) -> Result<RunningState, S::Error> {
        todo!()
    }

    /// The slot, for a board that needs to reach it directly.
    pub fn slot(&self) -> &S {
        &self.slot
    }

    /// The slot, mutably, for a board that needs to reach it directly.
    pub fn slot_mut(&mut self) -> &mut S {
        &mut self.slot
    }
}
