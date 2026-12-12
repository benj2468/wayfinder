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
