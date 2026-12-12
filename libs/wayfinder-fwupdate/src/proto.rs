//! Conversion between [`FirmwareManifest`] and the management API's
//! `wayfinder.v1alpha.FirmwareManifest` (design 31 §3.3).
//!
//! The wire message is looser than the signed format: its integers are
//! `uint32`, its digest and signature are byte strings of any length, and its
//! build strings are unbounded. [`FirmwareManifest::from_proto`] refuses
//! anything the signed format cannot represent, before a signature check
//! could be asked to vouch for a value it never covered. Decoding allocates
//! nothing; encoding, which only a signing tool does, does.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use core::fmt;
use core::fmt::Debug;

use wayfinder_protos::wayfinder::v1alpha as wire;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_request::Request as RequestKind;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_response::Response as ResponseKind;

use crate::BoardId;
use crate::BuildId;
use crate::FirmwareManifest;
use crate::FirmwareSlot;
use crate::RunningState;
use crate::UpdateError;
use crate::Updater;

/// Why a wire manifest cannot become a [`FirmwareManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireManifestError {
    /// `format` does not fit the one byte the signed format gives it.
    Format(u32),
    /// The manifest carries no `build`.
    MissingBuild,
    /// `image_sha512` is this many bytes, not 64.
    Digest(usize),
    /// `signature` is this many bytes, not 64.
    Signature(usize),
    /// `build.version` is this many bytes, over [`crate::manifest::MAX_VERSION_LEN`].
    VersionTooLong(usize),
    /// `build.commit` is this many bytes, over [`crate::manifest::MAX_COMMIT_LEN`].
    CommitTooLong(usize),
}

impl fmt::Display for WireManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Format(format) => write!(f, "manifest format {format} does not fit a byte"),
            Self::MissingBuild => f.write_str("manifest carries no build"),
            Self::Digest(len) => write!(f, "image digest is {len} bytes, not 64"),
            Self::Signature(len) => write!(f, "signature is {len} bytes, not 64"),
            Self::VersionTooLong(len) => write!(
                f,
                "build version is {len} bytes, over {}",
                crate::manifest::MAX_VERSION_LEN
            ),
            Self::CommitTooLong(len) => write!(
                f,
                "build commit is {len} bytes, over {}",
                crate::manifest::MAX_COMMIT_LEN
            ),
        }
    }
}

impl FirmwareManifest {
    /// This manifest as the management API carries it.
    pub fn to_proto(&self) -> wire::FirmwareManifest {
        wire::FirmwareManifest {
            format: u32::from(self.format),
            board: self.board.get(),
            image_len: self.image_len,
            image_sha512: self.image_sha512.to_vec(),
            build: Some(wire::FirmwareBuildId {
                version: self.build.version.as_str().into(),
                commit: self.build.commit.as_str().into(),
                dirty: self.build.dirty,
            }),
            security_version: self.security_version,
            signature: self.signature.to_vec(),
        }
    }

    /// The manifest `wire` describes, if the signed format can represent it.
    ///
    /// Checks shape only; whether it is signed, and for this board, is
    /// [`Updater::begin`](crate::Updater::begin)'s to decide.
    pub fn from_proto(wire: &wire::FirmwareManifest) -> Result<Self, WireManifestError> {
        let format =
            u8::try_from(wire.format).map_err(|_| WireManifestError::Format(wire.format))?;
        let build = wire.build.as_ref().ok_or(WireManifestError::MissingBuild)?;
        let image_sha512 = wire
            .image_sha512
            .as_slice()
            .try_into()
            .map_err(|_| WireManifestError::Digest(wire.image_sha512.len()))?;
        let signature = wire
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| WireManifestError::Signature(wire.signature.len()))?;
        let version = build
            .version
            .as_str()
            .try_into()
            .map_err(|_| WireManifestError::VersionTooLong(build.version.len()))?;
        let commit = build
            .commit
            .as_str()
            .try_into()
            .map_err(|_| WireManifestError::CommitTooLong(build.commit.len()))?;
        Ok(Self {
            format,
            board: BoardId::new(wire.board),
            image_len: wire.image_len,
            image_sha512,
            build: BuildId {
                version,
                commit,
                dirty: build.dirty,
            },
            security_version: wire.security_version,
            signature,
        })
    }
}

/// What a board's management arm hands the firmware requests to (design 31
/// §3.3): the four `RequestFacet::Device` kinds, answered from the board's
/// update machinery rather than from router state. The firmware counterpart
/// of `wayfinder_protos::service::WayfinderService`, which answers the rest.
///
/// Object-safe, so the HAL-agnostic embedded driver can hold a
/// `&mut dyn FirmwareService` without knowing the board's slot type.
pub trait FirmwareService {
    /// Answer one firmware request. A kind that is not one of the four gets an
    /// error response; the driver routes by facet, so that is a bug to read in
    /// the reply, not a reason to stop the node.
    fn handle(&mut self, request: &RequestKind) -> wire::WayfinderResponse;

    /// Whether a `FinishFirmwareUpdate` armed an image, so the node should
    /// reset into it once the reply has left (design 31 §3.7 step 1).
    fn restart_requested(&self) -> bool;

    /// Reset the part. Called by the driver a short delay after
    /// [`restart_requested`](Self::restart_requested) turns true, never from
    /// [`handle`](Self::handle), so the `Finish` reply is not lost in the
    /// reset.
    fn restart(&mut self) -> !;
}

/// [`FirmwareService`] over an [`Updater`]: the wire half of a board's
/// update path, with no board in it.
///
/// What it adds to the `Updater` is what the protocol reports and the state
/// machine does not keep: the build the node runs, and how the last attempt
/// ended.
pub struct ManagedUpdater<S: FirmwareSlot> {
    updater: Updater<S>,
    running: wire::BuildInfo,
    last_attempt: wire::FirmwareAttemptOutcome,
    last_rejection: Option<String>,
    restart: fn() -> !,
}

impl<S: FirmwareSlot> ManagedUpdater<S>
where
    S::Error: Debug,
{
    /// Serve `updater`'s firmware requests on a node running `running`.
    ///
    /// `last_attempt` is what the board learned at boot about the update
    /// before this one (activated, reverted, or none); `restart` resets the
    /// part, for [`FirmwareService::restart`].
    pub fn new(
        updater: Updater<S>,
        running: wire::BuildInfo,
        last_attempt: wire::FirmwareAttemptOutcome,
        restart: fn() -> !,
    ) -> Self {
        Self {
            updater,
            running,
            last_attempt,
            last_rejection: None,
            restart,
        }
    }

    /// The state machine underneath, for the board's probation logic
    /// (confirming the running image).
    pub fn updater_mut(&mut self) -> &mut Updater<S> {
        &mut self.updater
    }
}

impl<S: FirmwareSlot> ManagedUpdater<S>
where
    S::Error: Debug,
{
    fn begin(&mut self, req: &wire::BeginFirmwareUpdateRequest) -> Result<ResponseKind, String> {
        let manifest = match req.manifest.as_deref().map(FirmwareManifest::from_proto) {
            Some(Ok(manifest)) => manifest,
            Some(Err(e)) => return Err(self.reject(format!("malformed manifest: {e}"))),
            None => return Err(self.reject(String::from("the request carries no manifest"))),
        };
        let result = self.updater.begin(&manifest);
        let staged_len = self.record(result)?;
        // A new session is under way: whatever ended the last one is no longer
        // the news, and `staged` now says how this one is going.
        self.last_attempt = wire::FirmwareAttemptOutcome::Unspecified;
        self.last_rejection = None;
        Ok(ResponseKind::BeginFirmwareUpdate(
            wire::BeginFirmwareUpdateResponse { staged_len },
        ))
    }

    fn status(&mut self) -> Result<ResponseKind, String> {
        let image_state = match self.updater.running_state() {
            Ok(RunningState::Confirmed) => wire::FirmwareImageState::Confirmed,
            Ok(RunningState::Probation) => wire::FirmwareImageState::Probation,
            Err(e) => return Err(format!("reading the firmware slot: {e:?}")),
        };
        let (staged, staged_len) = match self.updater.staged() {
            Some((manifest, len)) => (Some(manifest.to_proto()), len),
            None => (None, 0),
        };
        Ok(ResponseKind::FirmwareStatus(
            wire::GetFirmwareStatusResponse {
                running: Some(self.running.clone()),
                image_state: image_state as i32,
                staged,
                staged_len,
                armed: self.updater.is_armed(),
                last_attempt: self.last_attempt as i32,
                last_rejection: self.last_rejection.clone().unwrap_or_default(),
            },
        ))
    }

    /// Turn an `Updater` result into the reply's, recording a failure as the
    /// last attempt's outcome so `GetFirmwareStatus` can report it after the
    /// client that caused it has gone.
    fn record<T>(&mut self, result: Result<T, UpdateError<S::Error>>) -> Result<T, String> {
        result.map_err(|e| match e {
            UpdateError::Rejected(rejection) => {
                self.reject(format!("update refused: {rejection:?}"))
            }
            UpdateError::Slot(e) => self.reject(format!("firmware slot failed: {e:?}")),
        })
    }

    fn reject(&mut self, reason: String) -> String {
        self.last_attempt = wire::FirmwareAttemptOutcome::Rejected;
        self.last_rejection = Some(reason.clone());
        reason
    }
}

impl<S: FirmwareSlot> FirmwareService for ManagedUpdater<S>
where
    S::Error: Debug,
{
    fn handle(&mut self, request: &RequestKind) -> wire::WayfinderResponse {
        let answer = match request {
            RequestKind::BeginFirmwareUpdate(req) => self.begin(req),
            RequestKind::WriteFirmwareChunk(req) => {
                let result = self.updater.write_chunk(req.offset, &req.data);
                self.record(result).map(|staged_len| {
                    ResponseKind::WriteFirmwareChunk(wire::WriteFirmwareChunkResponse {
                        staged_len,
                    })
                })
            }
            RequestKind::FinishFirmwareUpdate(_) => {
                let result = self.updater.finish();
                self.record(result)
                    .map(|()| ResponseKind::Empty(wire::Empty {}))
            }
            RequestKind::GetFirmwareStatus(_) => self.status(),
            _ => Err(String::from("not a firmware request")),
        };
        wire::WayfinderResponse {
            response: Some(
                answer
                    .unwrap_or_else(|message| ResponseKind::Error(wire::ErrorResponse { message })),
            ),
        }
    }

    fn restart_requested(&self) -> bool {
        self.updater.is_armed()
    }

    fn restart(&mut self) -> ! {
        (self.restart)()
    }
}
