//! `wayfinderctl firmware` — sign a board image, push it over the management
//! API, and read back what the board runs (design 31).
//!
//! Two halves, split the way `cert` and `csr` are:
//!
//! * **`sign` is offline.** It runs wherever the firmware signing key lives and
//!   writes a manifest file the operator carries to `push`. It never opens a
//!   connection. The key is *not* the mesh root (design 31 §3.5): a mesh root
//!   says who may join a mesh, and a board can be moved between meshes over
//!   `SetAuth`, so tying code signing to it would make "who can run code on
//!   this board" change with an RPC.
//! * **`push` and `status` talk to the node you name**, over the same
//!   `--connect`/`--serial` every node-scoped group uses.
//!
//! `push` is resumable rather than retried. The node keeps how far it got
//! while it stays up, and a `BeginFirmwareUpdate` with the same manifest
//! answers with that length, so the whole of resuming is running the same
//! command again: nothing is remembered on this side, and nothing needs to be.

use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::bail;
use clap::Subcommand;
use prost::Message;
use serde::Serialize;
use sha2::Digest;
use sha2::Sha512;
use wayfinder_auth::Keypair;
use wayfinder_client::Client;
use wayfinder_client::ServerError;
pub use wayfinder_client::firmware::CHUNK_LEN;
use wayfinder_client::firmware::OutOfStep;
pub use wayfinder_client::firmware::PushJob;
pub use wayfinder_client::firmware::check_image;
use wayfinder_fwupdate::BoardId;
use wayfinder_fwupdate::BuildId;
use wayfinder_fwupdate::FirmwareManifest;
use wayfinder_fwupdate::MANIFEST_FORMAT;
use wayfinder_protos::wayfinder::v1alpha as wire;

use crate::output;
use crate::output::OutputFormat;

/// How many progress lines a streamed push prints over a whole image.
///
/// A line per chunk would be ~170 lines for one image; one per tenth says the
/// transfer is moving without burying the result under it.
const PROGRESS_STEPS: u64 = 10;

/// Sign, push, and inspect board firmware.
#[derive(Subcommand, Debug)]
pub enum FirmwareCommand {
    /// Sign a raw board image and write a `.wffw` bundle of manifest and image
    /// (offline; no node connection).
    ///
    /// With `--manifest-only`, writes just the manifest, for anyone who keeps
    /// the raw `.bin` separately.
    ///
    /// The manifest says which board the image is for, its length and SHA-512,
    /// the build it is, and its anti-rollback level, all under one Ed25519
    /// signature. A board checks that signature before it erases anything.
    Sign(SignArgs),
    /// Stage a signed image on the node, verify it, and arm it.
    ///
    /// Checks locally that the image matches the manifest's length and
    /// SHA-512 before sending anything. Resumes from whatever the node has
    /// already staged for the same manifest, so a transfer that dropped
    /// mid-way is finished by running the same command again. On success the
    /// node resets into the new image about half a second later, and runs it
    /// on probation until it confirms itself.
    ///
    /// Name either one bundle (`push fw.wffw`) or a separate manifest and
    /// image (`push --manifest M --image I`); the two forms cannot be mixed.
    #[command(group(
        clap::ArgGroup::new("source").required(true).multiple(true).args(["bundle", "manifest"])
    ))]
    Push {
        /// The `.wffw` bundle `firmware sign` wrote: manifest and image in one
        /// file.
        #[arg(conflicts_with_all = ["manifest", "image"])]
        bundle: Option<PathBuf>,
        /// The manifest `firmware sign --manifest-only` wrote.
        #[arg(long, requires = "image")]
        manifest: Option<PathBuf>,
        /// The raw image the manifest was signed over.
        #[arg(long, requires = "manifest")]
        image: Option<PathBuf>,
    },
    /// What the node runs, whether that build has confirmed itself, any update
    /// in progress, and how the last attempt ended.
    Status,
}

/// Everything `firmware sign` needs.
///
/// The build identity is given explicitly rather than taken from this
/// checkout: the signer may run anywhere, and the identity that matters is the
/// image's, which this tool has no way to read out of a raw binary.
#[derive(clap::Args, Debug, Clone)]
pub struct SignArgs {
    /// The firmware signing key: a 32-byte Ed25519 seed, the same raw format
    /// `cert keygen --out-seed` writes. Not the mesh root seed; see design 31
    /// §3.5. `cert show <file>` prints the public half a board must be built
    /// to trust.
    #[arg(long)]
    pub signing_key: PathBuf,
    /// The raw application image (`.bin`), exactly as it will be staged.
    #[arg(long)]
    pub image: PathBuf,
    /// The board the image is built for, as that board's firmware numbers
    /// itself (decimal, or `0x`-prefixed hex). A board refuses any other.
    #[arg(long, value_parser = crate::cert::parse_u32)]
    pub board: u32,
    /// The anti-rollback level. A board refuses an image below the level it
    /// runs; equal is allowed. Bumped by hand, only when a release fixes
    /// something a downgrade would reintroduce.
    #[arg(long)]
    pub security_version: u32,
    /// The image's version string, as the board will report it. At most 64
    /// bytes.
    #[arg(long)]
    pub build_version: String,
    /// The commit the image was built from. At most 40 bytes (a full hex
    /// SHA-1).
    #[arg(long)]
    pub build_commit: String,
    /// The image was built from a tree with uncommitted changes.
    #[arg(long)]
    pub build_dirty: bool,
    /// Where to write the result: a `.wffw` bundle of manifest and image, or
    /// with `--manifest-only` the bare manifest (an encoded
    /// `wayfinder.v1alpha.FirmwareManifest`).
    #[arg(long)]
    pub out: PathBuf,
    /// Write only the manifest, not a bundle, for keeping the raw `.bin`
    /// separate. Push it with `--manifest` and `--image`.
    #[arg(long)]
    pub manifest_only: bool,
}

/// Build and sign the manifest for `image`.
///
/// Refuses what a board would refuse anyway and the operator can fix here: an
/// empty image, one too long for the manifest's `u32` length, and build
/// strings past the signed format's bounds. The signing key is taken as a
/// seed rather than a [`Keypair`] so the caller cannot hand over some other
/// key it happened to hold.
pub fn sign_manifest(
    signing_seed: &[u8; 32],
    image: &[u8],
    board: u32,
    security_version: u32,
    build_version: &str,
    build_commit: &str,
    build_dirty: bool,
) -> anyhow::Result<FirmwareManifest> {
    if image.is_empty() {
        bail!("the image is empty; there is nothing to sign");
    }
    let image_len = u32::try_from(image.len())
        .with_context(|| format!("the image is {} bytes, past a u32 length", image.len()))?;
    let version = build_version.try_into().map_err(|_| {
        anyhow::anyhow!(
            "--build-version is {} bytes; the signed format holds at most {}",
            build_version.len(),
            wayfinder_fwupdate::manifest::MAX_VERSION_LEN
        )
    })?;
    let commit = build_commit.try_into().map_err(|_| {
        anyhow::anyhow!(
            "--build-commit is {} bytes; the signed format holds at most {}",
            build_commit.len(),
            wayfinder_fwupdate::manifest::MAX_COMMIT_LEN
        )
    })?;
    let mut manifest = FirmwareManifest {
        format: MANIFEST_FORMAT,
        board: BoardId::new(board),
        image_len,
        image_sha512: Sha512::digest(image).into(),
        build: BuildId {
            version,
            commit,
            dirty: build_dirty,
        },
        security_version,
        signature: [0; 64],
    };
    manifest.sign(&Keypair::from_seed(signing_seed));
    Ok(manifest)
}

/// Run `firmware sign`: read the key and image, sign, write the manifest, and
/// say what was signed.
pub fn sign(args: &SignArgs) -> anyhow::Result<()> {
    let seed = crate::cert::read_seed(&args.signing_key)?;
    let image = std::fs::read(&args.image)
        .with_context(|| format!("reading image {}", args.image.display()))?;
    let manifest = sign_manifest(
        &seed,
        &image,
        args.board,
        args.security_version,
        &args.build_version,
        &args.build_commit,
        args.build_dirty,
    )?;
    let manifest_bytes = manifest.to_proto().encode_to_vec();
    if args.manifest_only {
        std::fs::write(&args.out, &manifest_bytes)
            .with_context(|| format!("writing manifest to {}", args.out.display()))?;
        println!("wrote firmware manifest to {}", args.out.display());
    } else {
        std::fs::write(
            &args.out,
            wayfinder_client::firmware::encode_bundle(&manifest_bytes, &image),
        )
        .with_context(|| format!("writing bundle to {}", args.out.display()))?;
        println!("wrote firmware bundle to {}", args.out.display());
    }
    println!("  board:            {:#x}", manifest.board.get());
    println!("  image:            {} bytes", manifest.image_len);
    println!("  sha512:           {}", hex(&manifest.image_sha512));
    println!("  build:            {}", describe_build(&manifest.build));
    println!("  security version: {}", manifest.security_version);
    println!(
        "  signed by:        {} (ed25519)",
        hex(&Keypair::from_seed(&seed).ed_pubkey())
    );
    Ok(())
}

/// Read a manifest file `firmware sign` wrote, refusing anything the signed
/// format cannot represent.
///
/// A file wrapper over [`wayfinder_client::firmware::decode_manifest`], which
/// the web dashboard shares; this adds only the path to its messages.
pub fn read_manifest(path: &Path) -> anyhow::Result<(wire::FirmwareManifest, FirmwareManifest)> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading manifest {}", path.display()))?;
    wayfinder_client::firmware::decode_manifest(&bytes)
        .with_context(|| format!("manifest {}", path.display()))
}

/// Read the manifest and image files and check they belong together.
pub fn load_job(manifest: &Path, image: &Path) -> anyhow::Result<PushJob> {
    let manifest_bytes = std::fs::read(manifest)
        .with_context(|| format!("reading manifest {}", manifest.display()))?;
    let image_bytes =
        std::fs::read(image).with_context(|| format!("reading image {}", image.display()))?;
    PushJob::new(&manifest_bytes, image_bytes).with_context(|| {
        format!(
            "manifest {} and image {}",
            manifest.display(),
            image.display()
        )
    })
}

/// What a `push` was told to send: one bundle, or a manifest and image kept
/// apart.
///
/// The three optional paths `clap` parses are folded into this once, right
/// after parsing, so everything after it matches on two cases and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushSource {
    /// A `.wffw` bundle holding both.
    Bundle(PathBuf),
    /// A manifest `firmware sign --manifest-only` wrote and the image it signs.
    Parts {
        /// The manifest file.
        manifest: PathBuf,
        /// The raw image file.
        image: PathBuf,
    },
}

impl PushSource {
    /// Fold `push`'s three optional paths into the form they name.
    ///
    /// `clap` guarantees exactly one form is present, so this is the one place
    /// that sees a combination it could not have produced (a hand-built
    /// command) and refuses it.
    pub fn from_args(
        bundle: Option<PathBuf>,
        manifest: Option<PathBuf>,
        image: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        match (bundle, manifest, image) {
            (Some(bundle), None, None) => Ok(Self::Bundle(bundle)),
            (None, Some(manifest), Some(image)) => Ok(Self::Parts { manifest, image }),
            _ => bail!("name either a bundle, or both --manifest and --image"),
        }
    }
}

/// Read what a `push` names and check it: a bundle, or a manifest and image
/// that belong together.
pub fn load_push(source: &PushSource) -> anyhow::Result<PushJob> {
    match source {
        PushSource::Bundle(bundle) => {
            let bytes = std::fs::read(bundle)
                .with_context(|| format!("reading bundle {}", bundle.display()))?;
            PushJob::from_bundle(bytes).with_context(|| format!("bundle {}", bundle.display()))
        }
        PushSource::Parts { manifest, image } => load_job(manifest, image),
    }
}

/// What a finished push did, for the JSON output and the human summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PushReport {
    /// The image's length in bytes.
    pub image_len: u32,
    /// Bytes the node already held when this run began; non-zero on a resume.
    pub resumed_from: u32,
    /// Bytes this run sent.
    pub sent: u32,
    /// The pushed build's version string, as signed.
    pub version: String,
    /// Whether the node verified and armed the image. Always true in a report
    /// that exists: anything short of that is an error.
    pub armed: bool,
}

/// Dispatch one `firmware` subcommand that needs a node.
///
/// `stream` prints progress lines as a push proceeds; it is ignored for JSON,
/// which has one document to emit and cannot emit it incrementally.
/// [`FirmwareCommand::Sign`] is offline and is refused here, for the same
/// reason `dispatch_query` refuses `cert`. A push loads its own job; a caller
/// that loaded and checked it before connecting uses [`run_push`] instead.
pub async fn run(
    cmd: FirmwareCommand,
    client: &mut Client,
    output: OutputFormat,
    stream: bool,
) -> anyhow::Result<String> {
    match cmd {
        FirmwareCommand::Sign(_) => {
            bail!("internal: `firmware sign` needs no connection and cannot be dispatched")
        }
        FirmwareCommand::Status => {
            output::firmware_status(&client.firmware_status().await?, output)
        }
        FirmwareCommand::Push {
            bundle,
            manifest,
            image,
        } => {
            let job = load_push(&PushSource::from_args(bundle, manifest, image)?)?;
            run_push(client, &job, output, stream).await
        }
    }
}

/// Push an already loaded and checked `job`, and render the result.
///
/// Split from [`run`] so the CLI can read and hash the image *before* it
/// connects, and not again after.
pub async fn run_push(
    client: &mut Client,
    job: &PushJob,
    output: OutputFormat,
    stream: bool,
) -> anyhow::Result<String> {
    let stream = stream && output == OutputFormat::Human;
    let report = push(client, job, stream).await?;
    render_push(&report, output)
}

/// Send `job` to the node: `Begin`, the chunks it does not yet hold, then
/// `Finish`.
///
/// The node replies to `Finish` and then resets, so the connection dying after
/// that reply is the success path and nothing here waits on it. A connection
/// lost *before* it is reported with how to resume, which is to run the same
/// command again: `Begin` with this manifest answers with the node's staged
/// length, and that is where the next run starts.
pub async fn push(client: &mut Client, job: &PushJob, stream: bool) -> anyhow::Result<PushReport> {
    let image_len = job.manifest().image_len;
    let resumed_from = client
        .begin_firmware_update(job.wire().clone())
        .await
        .map_err(|error| {
            // Only a refusal is "the node did not accept it"; a transport
            // error means nobody was asked, or nobody answered.
            if error.downcast_ref::<ServerError>().is_some() {
                error.context("the node did not accept the manifest")
            } else {
                error.context("could not ask the node to begin the update")
            }
        })?;
    if resumed_from > image_len {
        bail!(
            "the node reports {resumed_from} bytes staged for an image of {image_len}; \
             it is not staging this image"
        );
    }
    if stream && resumed_from > 0 {
        println!("resuming at {resumed_from} of {image_len} bytes");
    }

    let mut staged = resumed_from;
    let mut next_report = next_progress_mark(staged, image_len);
    while staged < image_len {
        let now = job
            .write_next(client, staged)
            .await
            .map_err(|e| chunk_failure(e, staged, image_len))?;
        staged = now;
        if stream && staged >= next_report {
            println!(
                "staged {staged} of {image_len} bytes ({}%)",
                u64::from(staged) * 100 / u64::from(image_len)
            );
            next_report = next_progress_mark(staged, image_len);
        }
    }

    client
        .finish_firmware_update()
        .await
        .map_err(finish_failure)?;
    Ok(PushReport {
        image_len,
        resumed_from,
        sent: image_len - resumed_from,
        version: job.manifest().build.version.as_str().to_string(),
        armed: true,
    })
}

/// The staged length at which the next progress line is due.
fn next_progress_mark(staged: u32, image_len: u32) -> u32 {
    let step = (u64::from(image_len) / PROGRESS_STEPS).max(1);
    let next = (u64::from(staged) / step + 1) * step;
    // Clamped so the last line is always the whole image.
    u32::try_from(next.min(u64::from(image_len))).unwrap_or(image_len)
}

/// Explain a chunk that did not land.
///
/// A refusal is the node's own reason, and a reply that disagrees with the
/// chunk sent is the node being out of step: both arrive on a sound
/// connection, and the message must not call either a lost connection. For the
/// second the operator's move is to run the command again, which resynchronises
/// from what the node holds. Anything else means the connection is gone, and
/// the move is the same, so that is what its message says too.
fn chunk_failure(error: anyhow::Error, offset: u32, image_len: u32) -> anyhow::Error {
    if error.downcast_ref::<ServerError>().is_some() {
        return error.context(format!("the node refused the chunk at byte {offset}"));
    }
    if error.downcast_ref::<OutOfStep>().is_some() {
        return error.context(format!(
            "the node is out of step with the chunk sent at byte {offset} of {image_len}; run \
             the same command again to resynchronise from what it has staged"
        ));
    }
    error.context(format!(
        "lost the connection at byte {offset} of {image_len}; run the same command again \
         to resume from what the node has staged"
    ))
}

/// Explain a `Finish` that did not come back.
///
/// The one ambiguous failure in a push: the node may have verified, armed and
/// reset before its reply reached us. Guessing either way would be wrong, so
/// the message names the command that can tell.
fn finish_failure(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<ServerError>().is_some() {
        return error.context("the node did not arm the image");
    }
    error.context(
        "lost the connection while the node was verifying the image. It may have armed it \
         and reset; once it is back, `wayfinderctl firmware status` says which build it runs",
    )
}

/// Render a finished push.
fn render_push(report: &PushReport, output: OutputFormat) -> anyhow::Result<String> {
    Ok(match output {
        OutputFormat::Json => serde_json::to_string_pretty(report)?,
        OutputFormat::Human => {
            let resumed = if report.resumed_from > 0 {
                format!(", resumed from byte {}", report.resumed_from)
            } else {
                String::new()
            };
            format!(
                "staged {} bytes{resumed}; verified and armed {}\n\
                 the node resets into it now and runs it on probation until it confirms \
                 itself; `wayfinderctl firmware status` shows which",
                report.image_len, report.version
            )
        }
    })
}

/// One line naming a signed build.
fn describe_build(build: &BuildId) -> String {
    let mut line = format!("{} ({})", build.version, build.commit);
    if build.dirty {
        line.push_str(", built from a modified tree");
    }
    line
}

/// Lower-case hex of a byte slice.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [5; 32];

    fn signed(image: &[u8]) -> FirmwareManifest {
        sign_manifest(&KEY, image, 0x52840, 3, "v1.2.3", "abc123", true).unwrap()
    }

    /// **A signed manifest verifies under the signing key's public half**, and
    /// under no other key — the check every board makes before erasing
    /// anything.
    #[test]
    fn a_signed_manifest_verifies_under_the_signing_key() {
        let manifest = signed(&[1, 2, 3, 4]);
        assert!(manifest.verify(&Keypair::from_seed(&KEY).ed_pubkey()));
        assert!(!manifest.verify(&Keypair::from_seed(&[6; 32]).ed_pubkey()));
    }

    /// The manifest carries what was asked for: the image's length and
    /// SHA-512, the board, the level and the build.
    #[test]
    fn a_signed_manifest_describes_the_image() {
        let image = vec![0xA5; 5000];
        let manifest = signed(&image);
        assert_eq!(manifest.format, MANIFEST_FORMAT);
        assert_eq!(manifest.board.get(), 0x52840);
        assert_eq!(manifest.image_len, 5000);
        assert_eq!(
            manifest.image_sha512,
            <[u8; 64]>::from(Sha512::digest(&image))
        );
        assert_eq!(manifest.security_version, 3);
        assert_eq!(manifest.build.version.as_str(), "v1.2.3");
        assert_eq!(manifest.build.commit.as_str(), "abc123");
        assert!(manifest.build.dirty);
    }

    /// **`sign` writes a file `push` reads back to the same manifest**, still
    /// verifying: the encoding on disk is the wire message, and nothing is
    /// lost crossing it.
    #[test]
    fn the_written_manifest_decodes_back_and_still_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("fw.seed");
        let image = dir.path().join("fw.bin");
        let out = dir.path().join("fw.manifest");
        crate::cert::write_secret(&key, &KEY).unwrap();
        std::fs::write(&image, vec![7u8; 3000]).unwrap();

        sign(&SignArgs {
            signing_key: key,
            image: image.clone(),
            board: 9,
            security_version: 1,
            build_version: "v0.1".into(),
            build_commit: "0123456789abcdef0123456789abcdef01234567".into(),
            build_dirty: false,
            out: out.clone(),
            manifest_only: true,
        })
        .unwrap();

        let (_, manifest) = read_manifest(&out).unwrap();
        assert!(manifest.verify(&Keypair::from_seed(&KEY).ed_pubkey()));
        assert_eq!(manifest.board.get(), 9);
        check_image(&manifest, &std::fs::read(&image).unwrap()).unwrap();
    }

    /// Nothing to sign, and strings the signed format cannot hold, are refused
    /// here rather than producing a manifest no board can parse.
    #[test]
    fn sign_refuses_what_the_format_cannot_carry() {
        assert!(sign_manifest(&KEY, &[], 1, 0, "v", "c", false).is_err());
        let long_version = "v".repeat(wayfinder_fwupdate::manifest::MAX_VERSION_LEN + 1);
        let err = sign_manifest(&KEY, &[1], 1, 0, &long_version, "c", false).unwrap_err();
        assert!(err.to_string().contains("--build-version"), "{err}");
        let long_commit = "c".repeat(wayfinder_fwupdate::manifest::MAX_COMMIT_LEN + 1);
        let err = sign_manifest(&KEY, &[1], 1, 0, "v", &long_commit, false).unwrap_err();
        assert!(err.to_string().contains("--build-commit"), "{err}");
    }

    /// A file that is not a manifest at all says so, rather than surfacing a
    /// bare protobuf error.
    #[test]
    fn read_manifest_names_a_file_that_is_not_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-a-manifest");
        std::fs::write(&path, [0xff; 7]).unwrap();
        let err = read_manifest(&path).unwrap_err();
        assert!(
            format!("{err:#}").contains("not a firmware manifest"),
            "{err:#}"
        );
    }

    /// Progress lines land on each tenth and finish on the whole image.
    #[test]
    fn progress_marks_step_by_tenths_and_end_at_the_image() {
        assert_eq!(next_progress_mark(0, 1000), 100);
        assert_eq!(next_progress_mark(150, 1000), 200);
        assert_eq!(next_progress_mark(950, 1000), 1000);
        // An image smaller than ten bytes still advances.
        assert_eq!(next_progress_mark(0, 3), 1);
    }
}
