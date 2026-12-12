//! The staging state machine (design 31 §3.3 and §3.4).

use crate::manifest::BoardId;
use crate::manifest::FirmwareManifest;
use crate::manifest::MANIFEST_FORMAT;
use crate::slot::FirmwareSlot;
use crate::slot::RunningState;
use sha2::Digest;
use sha2::Sha512;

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
    /// The running image is on probation and has not confirmed itself. The
    /// staging slot holds the previous image until it does: that is what the
    /// bootloader reverts to, so nothing may be staged over it.
    OnProbation,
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

/// Bytes hashed per slot read at `Finish`. Bounded so the digest pass costs a
/// fixed, small stack frame whatever the image size.
const READ_BLOCK: usize = 256;

/// Where the session stands.
///
/// `Staging` is far larger than the other two, and that is fine: one updater
/// lives for the node's life, so the enum's size is paid once whichever
/// variant it holds, and boxing would need the allocator this crate avoids.
#[allow(clippy::large_enum_variant)]
enum State {
    /// No session.
    Idle,
    /// A verified manifest is open and `staged_len` of its image is in the slot.
    Staging {
        manifest: FirmwareManifest,
        /// Bytes `[0, staged_len)` are written and are this image's.
        staged_len: u32,
        /// Bytes `[0, erased_up_to)` have been erased in this session. Always
        /// a page boundary or the slot's capacity, and never below
        /// `staged_len`.
        erased_up_to: u32,
    },
    /// The staged image passed its digest and the bootloader is armed.
    Armed,
}

/// The staging state machine: `Idle → Staging → Armed`.
///
/// Held in RAM only. A reset mid-transfer loses the session, and the bytes
/// already in the slot are not trusted across it (design 31 §3.4).
pub struct Updater<S: FirmwareSlot> {
    slot: S,
    signing_key: [u8; 32],
    running: RunningImage,
    state: State,
    last_rejection: Option<Rejection>,
}

impl<S: FirmwareSlot> Updater<S> {
    /// An idle updater over `slot`, accepting manifests signed by
    /// `signing_key` for the image described by `running`.
    pub fn new(slot: S, signing_key: [u8; 32], running: RunningImage) -> Self {
        Self {
            slot,
            signing_key,
            running,
            state: State::Idle,
            last_rejection: None,
        }
    }

    /// `BeginFirmwareUpdate`: open a staging session for `manifest`; returns
    /// the staged length to continue from.
    ///
    /// Erases nothing. The same manifest again returns the current staged
    /// length, which is how a client resumes. Any other accepted manifest
    /// replaces the session and starts from 0. A refused one leaves an open
    /// session as it was: whoever can reach the port can send a bad manifest,
    /// and that must not cost an operator a half-finished transfer.
    ///
    /// Refused while the running image is on probation: the slot then holds
    /// the previous image, the only thing the bootloader can revert to, and
    /// erasing it turns a revert into a brick. A session can only be opened
    /// on probation, never carried into it (the updater lives in RAM and
    /// probation starts at boot), so `Begin` is the one place to check.
    pub fn begin(&mut self, manifest: &FirmwareManifest) -> Result<u32, UpdateError<S::Error>> {
        if !matches!(self.state, State::Armed)
            && self.slot.running_state().map_err(UpdateError::Slot)? == RunningState::Probation
        {
            self.last_rejection = Some(Rejection::OnProbation);
            return Err(UpdateError::Rejected(Rejection::OnProbation));
        }
        if let Err(why) = self.judge(manifest) {
            if why != Rejection::Armed {
                self.last_rejection = Some(why);
            }
            return Err(UpdateError::Rejected(why));
        }
        if let State::Staging {
            manifest: open,
            staged_len,
            ..
        } = &self.state
            && open == manifest
        {
            return Ok(*staged_len);
        }
        self.state = State::Staging {
            manifest: manifest.clone(),
            staged_len: 0,
            erased_up_to: 0,
        };
        Ok(0)
    }

    /// Every check `Begin` makes, cheapest first; the signature before
    /// anything that trusts a field.
    fn judge(&self, manifest: &FirmwareManifest) -> Result<(), Rejection> {
        if matches!(self.state, State::Armed) {
            return Err(Rejection::Armed);
        }
        if manifest.format != MANIFEST_FORMAT {
            return Err(Rejection::UnknownFormat {
                format: manifest.format,
            });
        }
        if !manifest.verify(&self.signing_key) {
            return Err(Rejection::BadSignature);
        }
        if manifest.board != self.running.board {
            return Err(Rejection::WrongBoard {
                manifest: manifest.board,
            });
        }
        if manifest.security_version < self.running.security_version {
            return Err(Rejection::Downgrade {
                floor: self.running.security_version,
                manifest: manifest.security_version,
            });
        }
        if manifest.image_len == 0 {
            return Err(Rejection::EmptyImage);
        }
        let capacity = self.slot.capacity();
        if manifest.image_len > capacity {
            return Err(Rejection::TooLarge {
                capacity,
                image_len: manifest.image_len,
            });
        }
        Ok(())
    }

    /// `WriteFirmwareChunk`: stage `bytes` at `offset`; returns the new
    /// staged length.
    ///
    /// `offset` must be the staged length. A re-send of the last chunk (it
    /// ends exactly at the staged length and its bytes match the slot) is a
    /// no-op, so a client whose reply was lost can retry. Pages are erased as
    /// the write reaches them, each once per session.
    ///
    /// A slot failure part-way through a write leaves bytes in the slot that
    /// cannot be written again without an erase. The session then steps back
    /// to the start of the page the write began in, which is re-erased when
    /// the transfer resumes; `Begin` with the same manifest reports where.
    pub fn write_chunk(&mut self, offset: u32, bytes: &[u8]) -> Result<u32, UpdateError<S::Error>> {
        let page = self.slot.erase_size().max(1);
        let capacity = self.slot.capacity();
        let State::Staging {
            manifest,
            staged_len,
            erased_up_to,
        } = &mut self.state
        else {
            return Err(UpdateError::Rejected(match self.state {
                State::Armed => Rejection::Armed,
                _ => Rejection::NotStaging,
            }));
        };
        let end = u64::from(offset) + bytes.len() as u64;

        if offset != *staged_len {
            let resend = !bytes.is_empty()
                && end == u64::from(*staged_len)
                && matches_slot(&mut self.slot, offset, bytes).map_err(UpdateError::Slot)?;
            return if resend {
                Ok(*staged_len)
            } else {
                Err(UpdateError::Rejected(Rejection::OutOfOrder {
                    expected: *staged_len,
                }))
            };
        }
        if end > u64::from(manifest.image_len) {
            return Err(UpdateError::Rejected(Rejection::PastEnd));
        }
        if bytes.is_empty() {
            return Ok(*staged_len);
        }
        // `end <= image_len <= capacity`, both `u32`.
        #[allow(clippy::cast_possible_truncation)]
        let end = end as u32;

        while *erased_up_to < end {
            let len = page.min(capacity - *erased_up_to);
            self.slot
                .erase(*erased_up_to, len)
                .map_err(UpdateError::Slot)?;
            *erased_up_to += len;
        }
        if let Err(e) = self.slot.write(offset, bytes) {
            let page_start = offset - offset % page;
            *staged_len = page_start;
            *erased_up_to = page_start;
            return Err(UpdateError::Slot(e));
        }
        *staged_len = end;
        Ok(end)
    }

    /// `FinishFirmwareUpdate`: check the staged image's digest and arm the
    /// bootloader.
    ///
    /// A digest mismatch closes the session: the bytes are not the signed
    /// image, and resuming would not change that. A slot failure keeps it,
    /// so `Finish` can be retried.
    pub fn finish(&mut self) -> Result<(), UpdateError<S::Error>> {
        let State::Staging {
            manifest,
            staged_len,
            ..
        } = &self.state
        else {
            return Err(UpdateError::Rejected(match self.state {
                State::Armed => Rejection::Armed,
                _ => Rejection::NotStaging,
            }));
        };
        if *staged_len != manifest.image_len {
            let why = Rejection::Incomplete {
                staged_len: *staged_len,
            };
            self.last_rejection = Some(why);
            return Err(UpdateError::Rejected(why));
        }
        let digest = digest_of(&mut self.slot, manifest.image_len).map_err(UpdateError::Slot)?;
        if digest != manifest.image_sha512 {
            self.state = State::Idle;
            self.last_rejection = Some(Rejection::DigestMismatch);
            return Err(UpdateError::Rejected(Rejection::DigestMismatch));
        }
        self.slot.arm().map_err(UpdateError::Slot)?;
        self.state = State::Armed;
        Ok(())
    }

    /// The open session's manifest and staged length, if one is open.
    pub fn staged(&self) -> Option<(&FirmwareManifest, u32)> {
        match &self.state {
            State::Staging {
                manifest,
                staged_len,
                ..
            } => Some((manifest, *staged_len)),
            State::Idle | State::Armed => None,
        }
    }

    /// Whether an image is armed for the next reset.
    pub fn is_armed(&self) -> bool {
        matches!(self.state, State::Armed)
    }

    /// The last refused `Begin` or `Finish`, for status. Refusals while armed
    /// are not recorded: they say nothing about an attempt.
    pub fn last_rejection(&self) -> Option<Rejection> {
        self.last_rejection
    }

    /// Confirm the running image, ending its probation.
    pub fn confirm(&mut self) -> Result<(), S::Error> {
        self.slot.confirm()
    }

    /// Whether the running image is confirmed or on probation.
    pub fn running_state(&mut self) -> Result<RunningState, S::Error> {
        self.slot.running_state()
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

/// Whether the slot holds `bytes` at `offset`, read back in bounded blocks.
fn matches_slot<S: FirmwareSlot>(
    slot: &mut S,
    offset: u32,
    bytes: &[u8],
) -> Result<bool, S::Error> {
    let mut buf = [0u8; READ_BLOCK];
    let mut at = offset;
    for want in bytes.chunks(READ_BLOCK) {
        let got = &mut buf[..want.len()];
        slot.read(at, got)?;
        if got != want {
            return Ok(false);
        }
        // A chunk is at most `READ_BLOCK` bytes.
        #[allow(clippy::cast_possible_truncation)]
        let step = want.len() as u32;
        at += step;
    }
    Ok(true)
}

/// SHA-512 of the slot's first `len` bytes.
fn digest_of<S: FirmwareSlot>(slot: &mut S, len: u32) -> Result<[u8; 64], S::Error> {
    let mut hasher = Sha512::new();
    let mut buf = [0u8; READ_BLOCK];
    let mut at = 0u32;
    while at < len {
        #[allow(clippy::cast_possible_truncation)]
        let n = (len - at).min(READ_BLOCK as u32) as usize;
        slot.read(at, &mut buf[..n])?;
        hasher.update(&buf[..n]);
        #[allow(clippy::cast_possible_truncation)]
        let step = n as u32;
        at += step;
    }
    Ok(hasher.finalize().into())
}
