//! The reusable half of pushing signed firmware to a node (design 31 §3.3):
//! decoding a manifest, checking an image against it, and sending one chunk.
//!
//! These live here rather than in `wayfinderctl` because two front ends push —
//! the CLI and the web dashboard — and the dashboard cannot depend on a binary
//! crate. What differs between them is *pacing*: the CLI runs the whole
//! transfer in one call and prints progress, while the dashboard must hand the
//! node's connection back between bounded steps so its poll is not starved.
//! So this module owns the checks and the single-chunk primitive, and each
//! front end owns its own loop.
//!
//! # The `.wffw` bundle
//!
//! What an operator carries is one file, so a manifest cannot be paired with
//! the wrong image: [`BUNDLE_MAGIC`] (`WFFW`), a version byte
//! ([`BUNDLE_VERSION`]), the manifest's length as a little-endian `u32`, the
//! manifest, then the image to the end of the file. [`encode_bundle`] writes
//! it and [`PushJob::from_bundle`] reads it back with every check
//! [`PushJob::new`] makes. It is host-side only: the node never sees a bundle,
//! only the `Begin`, chunks and `Finish` the tool cuts it into (design 31
//! §3.2), because the node verifies the small manifest before erasing anything
//! and cannot hold an image in RAM.

use std::fmt;

use anyhow::bail;
use anyhow::ensure;
use prost::Message;
use sha2::Digest;
use sha2::Sha512;
use wayfinder_fwupdate::FirmwareManifest;
use wayfinder_protos::wayfinder::v1alpha as wire;

use crate::Client;

/// Payload bytes per `WriteFirmwareChunk` (design 31 §3.3).
///
/// The management frame limit is 4 KiB, and 2 KiB of payload leaves the
/// envelope room inside it. It is also the batch size the dongle's 32 KiB heap
/// was settled on for `GetLogs`, so a chunk never asks a board for more than a
/// log page already does.
pub const CHUNK_LEN: usize = 2048;

/// The first four bytes of a bundle file.
pub const BUNDLE_MAGIC: [u8; 4] = *b"WFFW";

/// The bundle layout version this code reads and writes.
pub const BUNDLE_VERSION: u8 = 1;

/// Bytes before the manifest: magic, version, and the `u32` manifest length.
const BUNDLE_HEADER_LEN: usize = 4 + 1 + 4;

/// The longest manifest a bundle may claim. A signed manifest is a few
/// hundred bytes at most.
///
/// Not a guard on memory: the claim only picks a split point inside bytes
/// already read. It gives a corrupt header a clear error instead of a vaguer
/// "runs past the end", and keeps `BUNDLE_HEADER_LEN + claimed` from
/// overflowing `usize` on a 32-bit target, where `u32::MAX` would.
pub const MAX_BUNDLE_MANIFEST_LEN: usize = 4096;

/// Lay out a bundle file from an encoded manifest and the image it signs.
///
/// Nothing is checked here; [`PushJob::from_bundle`] makes every check on the
/// way back in, so a mismatched pair is refused when it is used, not when it
/// is written.
pub fn encode_bundle(manifest_bytes: &[u8], image: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BUNDLE_HEADER_LEN + manifest_bytes.len() + image.len());
    out.extend_from_slice(&BUNDLE_MAGIC);
    out.push(BUNDLE_VERSION);
    // A manifest is bounded far below `u32::MAX`; saturating keeps this total
    // and `from_bundle` refuses an over-long claim anyway.
    out.extend_from_slice(
        &u32::try_from(manifest_bytes.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(manifest_bytes);
    out.extend_from_slice(image);
    out
}

/// Decode the bytes of a manifest file `wayfinderctl firmware sign` wrote,
/// refusing anything the signed format cannot represent.
///
/// Returns both forms: the wire message is what `Begin` carries, verbatim, so
/// a resume sends the node byte-for-byte the manifest it already holds; the
/// parsed one is what the local image check reads.
pub fn decode_manifest(bytes: &[u8]) -> anyhow::Result<(wire::FirmwareManifest, FirmwareManifest)> {
    let wire = wire::FirmwareManifest::decode(bytes).map_err(|e| {
        anyhow::anyhow!(
            "not a firmware manifest (an encoded wayfinder.v1alpha.FirmwareManifest): {e}"
        )
    })?;
    let manifest = FirmwareManifest::from_proto(&wire)
        .map_err(|e| anyhow::anyhow!("the firmware manifest is malformed: {e}"))?;
    Ok((wire, manifest))
}

/// Check that `image` is the image `manifest` was signed over.
///
/// The node checks the same digest at `Finish`, but only after every byte has
/// crossed the link and been written to flash. The wrong file is the likeliest
/// mistake, and catching it here costs one hash instead of a whole transfer
/// and a rejection.
pub fn check_image(manifest: &FirmwareManifest, image: &[u8]) -> anyhow::Result<()> {
    if u64::try_from(image.len()).ok() != Some(u64::from(manifest.image_len)) {
        bail!(
            "the image is {} bytes but the manifest was signed over {}; is this the image \
             it was signed for?",
            image.len(),
            manifest.image_len
        );
    }
    let digest: [u8; 64] = Sha512::digest(image).into();
    if digest != manifest.image_sha512 {
        bail!(
            "the image's SHA-512 does not match the manifest's; is this the image it was \
             signed for?"
        );
    }
    Ok(())
}

/// The node's reply to a chunk disagreed with the push's own arithmetic: it
/// reports a staged length other than where the chunk ended.
///
/// Its own type because it is a *whole reply on a sound stream*, unlike a lost
/// connection, and a caller that reconnects on every error needs to tell them
/// apart. The way back is a fresh `Begin`, which answers with what the node
/// actually holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfStep {
    /// The staged length the node reported.
    pub reported: u32,
    /// Where the chunk just sent ended, so what it should have reported.
    pub expected: u32,
}

impl fmt::Display for OutOfStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the node reports {} bytes staged after a chunk ending at {}; it is out of step \
             with this update, and staging it again resynchronises",
            self.reported, self.expected
        )
    }
}

impl std::error::Error for OutOfStep {}

/// A push, decoded and checked, ready to send.
///
/// Holding one proves the image matches the manifest, so nothing built from it
/// can stage the wrong bytes on a node. The fields are private for exactly
/// that reason: the only way to a `PushJob` is [`PushJob::new`], which checks,
/// and nothing can swap in a different image afterwards.
pub struct PushJob {
    /// The manifest exactly as decoded, for `Begin`.
    wire: wire::FirmwareManifest,
    /// The same manifest, parsed.
    manifest: FirmwareManifest,
    /// The image bytes, already checked against `manifest`.
    image: Vec<u8>,
}

impl fmt::Debug for PushJob {
    /// The manifest and the image's length, never its bytes: a job is
    /// megabytes, and a log line or a failed assertion that printed it would
    /// bury everything else.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushJob")
            .field("manifest", &self.manifest)
            .field("image_len", &self.image.len())
            .finish()
    }
}

impl PushJob {
    /// Decode `manifest_bytes` and check `image` is the image it was signed
    /// over. Nothing is sent; a mismatch is refused here, before any node is
    /// involved.
    pub fn new(manifest_bytes: &[u8], image: Vec<u8>) -> anyhow::Result<Self> {
        let (wire, manifest) = decode_manifest(manifest_bytes)?;
        check_image(&manifest, &image)?;
        Ok(Self {
            wire,
            manifest,
            image,
        })
    }

    /// The manifest exactly as it decoded: what `Begin` carries, verbatim, so
    /// a resume sends the node the bytes it already holds.
    pub fn wire(&self) -> &wire::FirmwareManifest {
        &self.wire
    }

    /// The manifest, parsed: the signed build, board and security version.
    pub fn manifest(&self) -> &FirmwareManifest {
        &self.manifest
    }

    /// The image, already checked against [`manifest`](Self::manifest).
    pub fn image(&self) -> &[u8] {
        &self.image
    }

    /// Split a bundle file into its manifest and image, then make the same
    /// checks [`PushJob::new`] does, so a bundle whose image is not the one
    /// its manifest signed is refused before anything is sent.
    ///
    /// Takes the bytes by value: the manifest is copied out and the buffer's
    /// own allocation, with the header and manifest drained from its front, is
    /// kept as the image, so the image is not copied a second time.
    pub fn from_bundle(mut bytes: Vec<u8>) -> anyhow::Result<Self> {
        ensure!(
            bytes.len() >= BUNDLE_HEADER_LEN && bytes[..4] == BUNDLE_MAGIC,
            "not a firmware bundle (expected a .wffw file from `wayfinderctl firmware sign`)"
        );
        ensure!(
            bytes[4] == BUNDLE_VERSION,
            "unknown firmware bundle version {} (this tool reads version {BUNDLE_VERSION})",
            bytes[4]
        );
        let claimed = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
        ensure!(
            claimed <= MAX_BUNDLE_MANIFEST_LEN,
            "the bundle claims a {claimed}-byte manifest; a manifest is at most \
             {MAX_BUNDLE_MANIFEST_LEN} bytes, so the file is corrupt"
        );
        let manifest_end = BUNDLE_HEADER_LEN + claimed;
        ensure!(
            manifest_end <= bytes.len(),
            "the bundle's manifest ({claimed} bytes) runs past the end of the file"
        );
        ensure!(
            manifest_end < bytes.len(),
            "the bundle holds a manifest but no image"
        );
        let manifest = bytes[BUNDLE_HEADER_LEN..manifest_end].to_vec();
        bytes.drain(..manifest_end);
        Self::new(&manifest, bytes)
    }

    /// The image's length in bytes, as the manifest signs it.
    pub fn image_len(&self) -> u32 {
        self.manifest.image_len
    }

    /// Send the chunk starting at `staged` (at most [`CHUNK_LEN`] bytes) and
    /// return the node's staged length afterwards.
    ///
    /// Errors if `staged` is at or past the end of the image, or if the node
    /// reports anything other than `staged` plus the chunk's length, which is
    /// an [`OutOfStep`]: it is not where the caller thinks, and the way back is
    /// a fresh `Begin`, which answers with what it actually holds. A refusal
    /// from the node is returned as the [`ServerError`](crate::ServerError) it
    /// is. Both are whole replies on a sound stream, so a caller can tell them
    /// from a lost connection by downcasting.
    pub async fn write_next(&self, client: &mut Client, staged: u32) -> anyhow::Result<u32> {
        let start = staged as usize;
        if start >= self.image.len() {
            bail!(
                "no chunk to send at byte {staged} of an image of {} bytes",
                self.image.len()
            );
        }
        let end = (start + CHUNK_LEN).min(self.image.len());
        // The slice is at most `CHUNK_LEN` bytes, so it fits a `u32`.
        let chunk_len = (end - start) as u32;
        let now = client
            .write_firmware_chunk(staged, self.image[start..end].to_vec())
            .await?;
        if now != staged + chunk_len {
            return Err(OutOfStep {
                reported: now,
                expected: staged + chunk_len,
            }
            .into());
        }
        Ok(now)
    }
}

#[cfg(test)]
mod tests {
    use wayfinder_auth::Keypair;
    use wayfinder_fwupdate::BoardId;
    use wayfinder_fwupdate::BuildId;
    use wayfinder_fwupdate::MANIFEST_FORMAT;

    use super::*;

    fn signed(image: &[u8]) -> FirmwareManifest {
        let mut manifest = FirmwareManifest {
            format: MANIFEST_FORMAT,
            board: BoardId::new(0x52840),
            image_len: image.len() as u32,
            image_sha512: Sha512::digest(image).into(),
            build: BuildId {
                version: "v1.2.3".try_into().unwrap(),
                commit: "abc123".try_into().unwrap(),
                dirty: false,
            },
            security_version: 3,
            signature: [0; 64],
        };
        manifest.sign(&Keypair::from_seed(&[5; 32]));
        manifest
    }

    fn encoded(manifest: &FirmwareManifest) -> Vec<u8> {
        manifest.to_proto().encode_to_vec()
    }

    /// **An image that is not the one signed is refused locally**, whether it
    /// differs in length or only in content.
    #[test]
    fn check_image_refuses_a_different_image() {
        let image = vec![1u8; 100];
        let manifest = signed(&image);
        check_image(&manifest, &image).unwrap();

        let err = check_image(&manifest, &image[..99]).unwrap_err();
        assert!(err.to_string().contains("99 bytes"), "{err}");

        let mut tampered = image.clone();
        tampered[50] ^= 1;
        let err = check_image(&manifest, &tampered).unwrap_err();
        assert!(err.to_string().contains("SHA-512"), "{err}");
    }

    /// Bytes that are not a manifest at all say so, rather than surfacing a
    /// bare protobuf error.
    #[test]
    fn decode_manifest_names_bytes_that_are_not_one() {
        let err = decode_manifest(&[0xff; 7]).unwrap_err();
        assert!(
            format!("{err:#}").contains("not a firmware manifest"),
            "{err:#}"
        );
    }

    /// An encoded manifest decodes to the same manifest, still verifying.
    #[test]
    fn decode_manifest_round_trips_a_signed_one() {
        let manifest = signed(&[9; 10]);
        let (wire, parsed) = decode_manifest(&encoded(&manifest)).unwrap();
        assert_eq!(parsed.image_len, 10);
        assert!(parsed.verify(&Keypair::from_seed(&[5; 32]).ed_pubkey()));
        assert_eq!(wire, manifest.to_proto());
    }

    /// **A job over the wrong image cannot be built**, so nothing built from
    /// one can stage wrong bytes; the right image builds.
    #[test]
    fn a_push_job_refuses_a_mismatched_image() {
        let image = vec![3u8; 5000];
        let bytes = encoded(&signed(&image));
        let job = PushJob::new(&bytes, image.clone()).unwrap();
        assert_eq!(job.image_len(), 5000);

        let mut wrong = image;
        wrong[4999] ^= 1;
        assert!(PushJob::new(&bytes, wrong).is_err());
    }

    /// A job over a manifest that does not decode is refused too.
    #[test]
    fn a_push_job_refuses_a_bad_manifest() {
        assert!(PushJob::new(&[0xff; 7], vec![1]).is_err());
    }

    /// **A job's parts are read through accessors**, so the only way to hold
    /// one is the checking constructor: nothing can swap in an image the
    /// manifest was not signed over.
    #[test]
    fn a_push_job_exposes_its_parts_read_only() {
        let image = vec![3u8; 100];
        let manifest = signed(&image);
        let job = PushJob::new(&encoded(&manifest), image.clone()).unwrap();

        assert_eq!(job.wire(), &manifest.to_proto());
        assert_eq!(job.manifest(), &manifest);
        assert_eq!(job.image(), image.as_slice());
    }

    /// A job's `Debug` says how long the image is and what the manifest signs,
    /// not the image: a log line must never carry megabytes of firmware.
    #[test]
    fn a_push_job_debug_shows_the_length_and_not_the_bytes() {
        let image = vec![0xabu8; 5000];
        let job = PushJob::new(&encoded(&signed(&image)), image).unwrap();

        let shown = format!("{job:?}");

        assert!(shown.contains("image_len: 5000"), "{shown}");
        assert!(shown.contains("v1.2.3"), "the manifest is shown: {shown}");
        assert!(shown.len() < 1000, "not the bytes: {} chars", shown.len());
    }

    /// **A bundle carries a manifest and its image through one file**: encoding
    /// then splitting yields a job equal to the one built from the two parts.
    #[test]
    fn a_bundle_round_trips_into_the_same_job() {
        let image = vec![3u8; 5000];
        let manifest = encoded(&signed(&image));
        let bundle = encode_bundle(&manifest, &image);
        assert_eq!(&bundle[..4], b"WFFW");
        assert_eq!(bundle[4], 1);
        let job = PushJob::from_bundle(bundle).unwrap();
        let direct = PushJob::new(&manifest, image.clone()).unwrap();
        assert_eq!(job.wire, direct.wire);
        assert_eq!(job.image, image);
    }

    /// **A bundle whose image is not the one its manifest signed is refused**,
    /// with the same checks `PushJob::new` makes.
    #[test]
    fn a_bundle_refuses_an_image_that_does_not_match_its_manifest() {
        let image = vec![3u8; 500];
        let manifest = encoded(&signed(&image));
        let mut tampered = image.clone();
        tampered[10] ^= 1;
        let err = PushJob::from_bundle(encode_bundle(&manifest, &tampered)).unwrap_err();
        assert!(format!("{err:#}").contains("SHA-512"), "{err:#}");
    }

    /// Each way a file can fail to be a bundle names itself.
    #[test]
    fn a_malformed_bundle_says_what_is_wrong() {
        let image = vec![3u8; 50];
        let manifest = encoded(&signed(&image));
        let good = encode_bundle(&manifest, &image);

        let err = PushJob::from_bundle(b"hello world, not a bundle".to_vec()).unwrap_err();
        assert!(err.to_string().contains("not a firmware bundle"), "{err}");
        let err = PushJob::from_bundle(Vec::new()).unwrap_err();
        assert!(err.to_string().contains("not a firmware bundle"), "{err}");

        let mut versioned = good.clone();
        versioned[4] = 2;
        let err = PushJob::from_bundle(versioned).unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");

        // A manifest length past the end of the file.
        let mut long = good.clone();
        long[5..9].copy_from_slice(&1000u32.to_le_bytes());
        let err = PushJob::from_bundle(long).unwrap_err();
        assert!(err.to_string().contains("past the end"), "{err}");

        // A manifest length no manifest has.
        let mut huge = good.clone();
        huge[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = PushJob::from_bundle(huge).unwrap_err();
        assert!(
            err.to_string().contains(&format!(
                "a manifest is at most {MAX_BUNDLE_MANIFEST_LEN} bytes"
            )),
            "{err}"
        );

        // No image after the manifest.
        let err = PushJob::from_bundle(encode_bundle(&manifest, &[])).unwrap_err();
        assert!(err.to_string().contains("no image"), "{err}");
    }

    /// **A claim of exactly the cap is not refused by the cap.** The limit is
    /// "more than the cap", so a header claiming `MAX_BUNDLE_MANIFEST_LEN` gets
    /// the next check's answer (the manifest runs past the end of a short
    /// file), not the cap's.
    #[test]
    fn a_manifest_claim_of_exactly_the_cap_is_not_refused_by_the_cap() {
        let mut at_cap = encode_bundle(&[0u8; 20], &[1u8; 20]);
        at_cap[5..9].copy_from_slice(&(MAX_BUNDLE_MANIFEST_LEN as u32).to_le_bytes());

        let err = PushJob::from_bundle(at_cap).unwrap_err();

        assert!(err.to_string().contains("past the end"), "{err}");
        assert!(!err.to_string().contains("at most"), "{err}");
    }

    /// A file with the right magic that stops inside the header is not a
    /// bundle, and is refused without indexing past its end.
    #[test]
    fn a_file_shorter_than_the_header_is_refused() {
        for len in 0..BUNDLE_HEADER_LEN {
            let mut short = encode_bundle(&[1, 2, 3], &[4, 5, 6]);
            short.truncate(len);
            let err = PushJob::from_bundle(short).unwrap_err();
            assert!(err.to_string().contains("not a firmware bundle"), "{err}");
        }
    }
}
