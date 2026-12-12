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

use core::fmt;

use wayfinder_protos::wayfinder::v1alpha as wire;

use crate::BoardId;
use crate::BuildId;
use crate::FirmwareManifest;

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
        todo!()
    }
}

impl FirmwareManifest {
    /// This manifest as the management API carries it.
    pub fn to_proto(&self) -> wire::FirmwareManifest {
        todo!()
    }

    /// The manifest `wire` describes, if the signed format can represent it.
    ///
    /// Checks shape only; whether it is signed, and for this board, is
    /// [`Updater::begin`](crate::Updater::begin)'s to decide.
    pub fn from_proto(wire: &wire::FirmwareManifest) -> Result<Self, WireManifestError> {
        todo!()
    }
}
