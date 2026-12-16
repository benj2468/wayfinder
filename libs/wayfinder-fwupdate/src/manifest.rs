//! The signed manifest an update is pushed under (design 31 §3.2).
//!
//! The signature covers a canonical byte string built from the fields, not
//! any wire encoding of the manifest. The management API carries the manifest
//! as a protobuf message, and a signature over prost's output would depend on
//! field order and encoding choices that a codec change could alter.

use heapless::String;
use wayfinder_auth::Keypair;
use wayfinder_auth::verify_signature;

/// The manifest format this build reads. A manifest naming another is refused.
pub const MANIFEST_FORMAT: u8 = 1;

/// Longest [`BuildId::version`] a manifest can carry, in bytes.
pub const MAX_VERSION_LEN: usize = 64;

/// Longest [`BuildId::commit`] a manifest can carry, in bytes: a full hex
/// SHA-1.
pub const MAX_COMMIT_LEN: usize = 40;

/// Prefixed to the signed bytes, so a firmware signature cannot be mistaken
/// for a signature over anything else the same key might sign.
pub const SIGNING_DOMAIN: &[u8] = b"wayfinder firmware manifest";

/// Upper bound on [`FirmwareManifest::signed_bytes`]'s output.
pub const SIGNED_BYTES_MAX: usize = SIGNING_DOMAIN.len()
    + 1 // format
    + 4 // board
    + 4 // image_len
    + 64 // image_sha512
    + 1 + MAX_VERSION_LEN
    + 1 + MAX_COMMIT_LEN
    + 1 // dirty
    + 4; // security_version

/// The board an image is linked for: an opaque number the integrating
/// firmware chooses, not a list this crate keeps.
///
/// Which boards exist is the integrator's business. Each board binary names
/// its own constant and hands it to [`RunningImage`](crate::RunningImage);
/// the signing tool stamps the same number into the manifest. This crate only
/// compares the two. Ids need to be distinct only among the boards that trust
/// one firmware signing key.
///
/// Inside the signature, because pushing the DK's image to a dongle would boot
/// code linked for `0x0` on a part whose application starts at `0x8000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BoardId(u32);

impl BoardId {
    /// The board an integrator numbers `id`.
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The number, as signed and as carried on the wire.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// The build identity of the image (design 23), for display and audit.
///
/// Signed, so what `GetFirmwareStatus` reports about a staged image is what
/// the signer said it was. Design 23's `source` is left out: it says how far
/// to trust a self-reported identity, and a signed one needs no such hedge.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuildId {
    /// The human-readable version, as `wayfinder-version` reports it.
    pub version: String<MAX_VERSION_LEN>,
    /// The commit hash the image was built from.
    pub commit: String<MAX_COMMIT_LEN>,
    /// Whether the tree had uncommitted changes.
    pub dirty: bool,
}

/// A signed statement of which image may be staged, and for which board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareManifest {
    /// The manifest format; [`MANIFEST_FORMAT`] for this build.
    pub format: u8,
    /// The board the image is linked for.
    pub board: BoardId,
    /// Bytes in the image that follows the manifest. Non-zero.
    pub image_len: u32,
    /// SHA-512 of those bytes, checked against the staged copy at `Finish`.
    pub image_sha512: [u8; 64],
    /// The image's build identity.
    pub build: BuildId,
    /// The anti-rollback level (§3.5): a running image refuses a manifest
    /// below its own. Bumped by hand; not the git hash.
    pub security_version: u32,
    /// Ed25519 over [`signed_bytes`](Self::signed_bytes).
    pub signature: [u8; 64],
}

impl FirmwareManifest {
    /// The canonical bytes the signature covers, written into `out`; returns
    /// how many.
    ///
    /// [`SIGNING_DOMAIN`], then every field but the signature in declaration
    /// order: integers little-endian, the two strings each prefixed by a
    /// one-byte length so no two field values can encode the same bytes.
    pub fn signed_bytes(&self, out: &mut [u8; SIGNED_BYTES_MAX]) -> usize {
        let mut w = Writer { out, at: 0 };
        w.put(SIGNING_DOMAIN);
        w.put(&[self.format]);
        w.put(&self.board.get().to_le_bytes());
        w.put(&self.image_len.to_le_bytes());
        w.put(&self.image_sha512);
        w.put_str(self.build.version.as_bytes());
        w.put_str(self.build.commit.as_bytes());
        w.put(&[u8::from(self.build.dirty)]);
        w.put(&self.security_version.to_le_bytes());
        w.at
    }

    /// Sign the manifest with `keypair`, replacing its signature.
    pub fn sign(&mut self, keypair: &Keypair) {
        let mut buf = [0u8; SIGNED_BYTES_MAX];
        let n = self.signed_bytes(&mut buf);
        self.signature = keypair.sign(&buf[..n]);
    }

    /// Whether the signature verifies under `signing_key`.
    pub fn verify(&self, signing_key: &[u8; 32]) -> bool {
        let mut buf = [0u8; SIGNED_BYTES_MAX];
        let n = self.signed_bytes(&mut buf);
        verify_signature(signing_key, &buf[..n], &self.signature)
    }
}

/// Appends into the fixed signed-bytes buffer.
///
/// Cannot overflow: [`SIGNED_BYTES_MAX`] is the sum of every field at its
/// bound, and the two strings are bounded by their `heapless` capacities,
/// which are below 256 so their lengths fit the one-byte prefix.
struct Writer<'a> {
    out: &'a mut [u8; SIGNED_BYTES_MAX],
    at: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let end = self.at + bytes.len();
        self.out[self.at..end].copy_from_slice(bytes);
        self.at = end;
    }

    fn put_str(&mut self, bytes: &[u8]) {
        const _: () = assert!(MAX_VERSION_LEN <= u8::MAX as usize);
        const _: () = assert!(MAX_COMMIT_LEN <= u8::MAX as usize);
        #[allow(clippy::cast_possible_truncation)]
        self.put(&[bytes.len() as u8]);
        self.put(bytes);
    }
}

/// Parse a firmware signing key's public half from 64 hex digits, as a board
/// takes it from its build environment (`WAYFINDER_FIRMWARE_KEY`). `None` for
/// anything else, so a malformed key turns updates off rather than trusting
/// a key nobody chose.
pub fn signing_key_from_hex(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    for (byte, pair) in key.iter_mut().zip(hex.chunks(2)) {
        let digit = |c: u8| (c as char).to_digit(16);
        *byte = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
    }
    Some(key)
}
