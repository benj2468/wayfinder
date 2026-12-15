//! `firmware sign` and `firmware push` against a mock board (design 31 §7).
//!
//! The board is a bare TLS acceptor speaking the management framing, not the
//! real host transport: a host has no firmware slot and answers every firmware
//! request with "unsupported" before the request reaches anything a test could
//! stand behind. What sits behind this acceptor is an in-memory model of the
//! node's half of the contract — staged bytes, strictly in-order offsets, a
//! re-sent last chunk as a no-op, a digest check at `Finish` — and the reset
//! that follows a successful `Finish`, as a closed connection.
//!
//! The mock can also drop a connection mid-push, *after* staging the chunk it
//! was sent and before replying: the case where the client cannot know how far
//! the node got, and so the case resume has to get right.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;

use clap::Parser;
use futures::SinkExt;
use futures::StreamExt;
use prost::Message;
use sha2::Digest;
use sha2::Sha512;
use tokio::net::TcpListener;
use tokio_util::codec::Decoder;
use tokio_util::codec::LengthDelimitedCodec;
use wayfinder_auth::Keypair;
use wayfinder_client::Endpoint;
use wayfinder_client::Identity;
use wayfinder_fwupdate::FirmwareManifest;
use wayfinder_protos::wayfinder::v1alpha::BeginFirmwareUpdateResponse;
use wayfinder_protos::wayfinder::v1alpha::BuildInfo;
use wayfinder_protos::wayfinder::v1alpha::Empty;
use wayfinder_protos::wayfinder::v1alpha::ErrorResponse;
use wayfinder_protos::wayfinder::v1alpha::FirmwareImageState;
use wayfinder_protos::wayfinder::v1alpha::GetFirmwareStatusResponse;
use wayfinder_protos::wayfinder::v1alpha::WayfinderRequest;
use wayfinder_protos::wayfinder::v1alpha::WayfinderResponse;
use wayfinder_protos::wayfinder::v1alpha::WriteFirmwareChunkResponse;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_request::Request;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_response::Response;
use wayfinderctl::Cli;
use wayfinderctl::Command;
use wayfinderctl::firmware::CHUNK_LEN;
use wayfinderctl::firmware::FirmwareCommand;
use wayfinderctl::output::OutputFormat;
use wayfinderctl::run_query;

/// The firmware signing key the tests sign with, and the board trusts.
const SIGNING_SEED: [u8; 32] = [0x5e; 32];

/// The board number the mock answers to.
const BOARD: u32 = 0x52840;

/// The mock's TLS identity; the client presents the same seed (self-key).
const NODE_SEED: [u8; 32] = [9; 32];

/// The node half of the update contract, shared across connections the way a
/// board's staging session outlives the connection that started it.
#[derive(Default)]
struct Board {
    /// The manifest of the open session, as `Begin` carried it.
    manifest: Option<FirmwareManifest>,
    /// The bytes staged so far.
    staged: Vec<u8>,
    /// Whether `Finish` verified the staged image and armed it.
    armed: bool,
    /// Every `Begin`, as the staged length it answered with.
    begins: Vec<u32>,
    /// Every chunk's `(offset, len)`, in arrival order.
    writes: Vec<(u32, usize)>,
    /// How many `Finish` requests arrived.
    finishes: u32,
    /// Firmware requests of any kind that arrived — zero means the client
    /// refused before sending anything.
    requests: u32,
    /// Drop the connection, after staging the chunk, once this many chunks
    /// have been staged in total. Cleared when it fires, so it happens once.
    drop_after_writes: Option<usize>,
    /// Answer the chunk that brings the total to this many with a staged
    /// length one byte short of the truth: a node that is out of step.
    misreport_after_writes: Option<usize>,
    /// Close the connection on `Begin` without replying.
    drop_on_begin: bool,
}

/// What one request does to the connection carrying it.
enum Outcome {
    /// Reply, and keep serving.
    Reply(Response),
    /// Reply, then close: the reset after a successful `Finish`.
    ReplyThenReset(Response),
    /// Close without replying: a cable pulled mid-push.
    Drop,
}

/// A refusal, as a board's management arm answers one.
fn refuse(message: impl Into<String>) -> Response {
    Response::Error(ErrorResponse {
        message: message.into(),
    })
}

impl Board {
    /// Serve one request the way a board's firmware slot would.
    fn handle(&mut self, request: Request) -> Outcome {
        self.requests += 1;
        match request {
            Request::BeginFirmwareUpdate(begin) => {
                if self.drop_on_begin {
                    return Outcome::Drop;
                }
                let Some(wire) = begin.manifest else {
                    return Outcome::Reply(refuse("no manifest"));
                };
                let manifest = match FirmwareManifest::from_proto(&wire) {
                    Ok(manifest) => manifest,
                    Err(e) => return Outcome::Reply(refuse(e.to_string())),
                };
                if !manifest.verify(&Keypair::from_seed(&SIGNING_SEED).ed_pubkey()) {
                    return Outcome::Reply(refuse("bad signature"));
                }
                if manifest.board.get() != BOARD {
                    return Outcome::Reply(refuse("wrong board"));
                }
                // The same manifest resumes; a different one restarts.
                if self.manifest.as_ref() != Some(&manifest) {
                    self.manifest = Some(manifest);
                    self.staged.clear();
                    self.armed = false;
                }
                let staged_len = self.staged.len() as u32;
                self.begins.push(staged_len);
                Outcome::Reply(Response::BeginFirmwareUpdate(BeginFirmwareUpdateResponse {
                    staged_len,
                }))
            }
            Request::WriteFirmwareChunk(chunk) => {
                if self.manifest.is_none() {
                    return Outcome::Reply(refuse("no update in progress"));
                }
                if chunk.data.len() > CHUNK_LEN {
                    return Outcome::Reply(refuse("chunk over 2 KiB"));
                }
                let staged_len = self.staged.len();
                let offset = chunk.offset as usize;
                let resend = offset + chunk.data.len() == staged_len
                    && self.staged[offset..] == chunk.data[..];
                if !resend {
                    if offset != staged_len {
                        return Outcome::Reply(refuse(format!(
                            "offset {offset} is not the staged length {staged_len}"
                        )));
                    }
                    self.staged.extend_from_slice(&chunk.data);
                    self.writes.push((chunk.offset, chunk.data.len()));
                }
                if self.drop_after_writes == Some(self.writes.len()) {
                    self.drop_after_writes = None;
                    return Outcome::Drop;
                }
                let short = u32::from(self.misreport_after_writes == Some(self.writes.len()));
                Outcome::Reply(Response::WriteFirmwareChunk(WriteFirmwareChunkResponse {
                    staged_len: self.staged.len() as u32 - short,
                }))
            }
            Request::FinishFirmwareUpdate(_) => {
                self.finishes += 1;
                let Some(manifest) = &self.manifest else {
                    return Outcome::Reply(refuse("no update in progress"));
                };
                if self.staged.len() != manifest.image_len as usize {
                    return Outcome::Reply(refuse("image not fully staged"));
                }
                let digest: [u8; 64] = Sha512::digest(&self.staged).into();
                if digest != manifest.image_sha512 {
                    return Outcome::Reply(refuse("digest mismatch"));
                }
                self.armed = true;
                Outcome::ReplyThenReset(Response::Empty(Empty {}))
            }
            Request::GetFirmwareStatus(_) => {
                Outcome::Reply(Response::FirmwareStatus(GetFirmwareStatusResponse {
                    running: Some(BuildInfo {
                        version: "v1.0.0".into(),
                        commit: "1111111".into(),
                        dirty: false,
                        source: 0,
                    }),
                    image_state: FirmwareImageState::Probation as i32,
                    staged: self.manifest.as_ref().map(FirmwareManifest::to_proto),
                    staged_len: self.staged.len() as u32,
                    armed: self.armed,
                    last_attempt: 0,
                    last_rejection: String::new(),
                }))
            }
            _ => Outcome::Reply(refuse("this mock serves firmware requests only")),
        }
    }
}

/// Encode one response frame.
fn frame(response: Response) -> tokio_util::bytes::Bytes {
    WayfinderResponse {
        response: Some(response),
    }
    .encode_to_vec()
    .into()
}

/// Spawn the mock board and return an endpoint that reaches it.
async fn spawn_board(board: Arc<Mutex<Board>>) -> Endpoint {
    let acceptor =
        tokio_rustls::TlsAcceptor::from(wayfinder_server::server_config(&NODE_SEED).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let board = Arc::clone(&board);
            tokio::spawn(async move {
                let mut framed = LengthDelimitedCodec::new().framed(tls);
                // The authentication frame: admitted on the node's own key.
                framed.next().await.unwrap().unwrap();
                framed.send(frame(Response::Empty(Empty {}))).await.unwrap();
                while let Some(Ok(bytes)) = framed.next().await {
                    let request = WayfinderRequest::decode(bytes).unwrap().request.unwrap();
                    let outcome = board.lock().unwrap().handle(request);
                    match outcome {
                        Outcome::Reply(response) => {
                            framed.send(frame(response)).await.unwrap();
                        }
                        Outcome::ReplyThenReset(response) => {
                            framed.send(frame(response)).await.unwrap();
                            return;
                        }
                        Outcome::Drop => return,
                    }
                }
            });
        }
    });
    Endpoint {
        addr: addr.into(),
        node_key: Keypair::from_seed(&NODE_SEED).ed_pubkey(),
        identity: Identity {
            seed: NODE_SEED,
            cert: Vec::new(),
        },
    }
}

/// An image of `len` bytes that is not periodic at the chunk size, so a chunk
/// staged at the wrong offset changes the digest.
fn image_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// Run `firmware sign` through the real argv, as an operator would, and
/// return the manifest path.
async fn sign(dir: &Path, image: &[u8]) -> (PathBuf, PathBuf) {
    let (out, image_path) = sign_with(dir, image, true).await;
    (out, image_path)
}

/// `firmware sign` writing the default bundle; returns the bundle path.
async fn sign_bundle(dir: &Path, image: &[u8]) -> PathBuf {
    sign_with(dir, image, false).await.0
}

/// `firmware sign`, optionally with `--manifest-only`.
async fn sign_with(dir: &Path, image: &[u8], manifest_only: bool) -> (PathBuf, PathBuf) {
    let key = dir.join("firmware.seed");
    let image_path = dir.join("firmware.bin");
    let manifest = dir.join("firmware.manifest");
    std::fs::write(&key, SIGNING_SEED).unwrap();
    std::fs::write(&image_path, image).unwrap();
    let mut argv = vec![
        "wayfinderctl",
        "firmware",
        "sign",
        "--signing-key",
        key.to_str().unwrap(),
        "--image",
        image_path.to_str().unwrap(),
        "--board",
        "0x52840",
        "--security-version",
        "2",
        "--build-version",
        "v1.1.0",
        "--build-commit",
        "0123456789abcdef0123456789abcdef01234567",
        "--out",
        manifest.to_str().unwrap(),
    ];
    if manifest_only {
        argv.push("--manifest-only");
    }
    wayfinderctl::run(Cli::parse_from(argv)).await.unwrap();
    (manifest, image_path)
}

/// `firmware push` for these files.
fn push(manifest: &Path, image: &Path) -> Command {
    Command::Firmware(FirmwareCommand::Push {
        bundle: None,
        manifest: Some(manifest.to_path_buf()),
        image: Some(image.to_path_buf()),
    })
}

/// `firmware push <bundle>`.
fn push_bundle(bundle: &Path) -> Command {
    Command::Firmware(FirmwareCommand::Push {
        bundle: Some(bundle.to_path_buf()),
        manifest: None,
        image: None,
    })
}

/// **A signed image is staged whole, in order, in 2 KiB chunks, and armed.**
/// The board resets after `Finish`, and the push still succeeds: the
/// connection dropping after that reply is the expected end.
#[tokio::test]
async fn push_stages_a_signed_image_in_order_and_arms_it() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(5 * CHUNK_LEN + 123);
    let (manifest, image_path) = sign(dir.path(), &image).await;
    let board = Arc::new(Mutex::new(Board::default()));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let rendered = run_query(push(&manifest, &image_path), &endpoint, OutputFormat::Human)
        .await
        .unwrap();
    assert!(rendered.contains("armed v1.1.0"), "{rendered}");

    let board = board.lock().unwrap();
    assert_eq!(board.staged, image);
    assert!(board.armed);
    assert_eq!(board.begins, vec![0]);
    assert_eq!(board.finishes, 1);
    let mut expected = 0u32;
    for &(offset, len) in &board.writes {
        assert_eq!(offset, expected, "chunks arrive strictly in order");
        assert!(len <= CHUNK_LEN && len > 0);
        expected += len as u32;
    }
    assert_eq!(board.writes.len(), 6);
}

/// **A push that lost its connection mid-transfer resumes where the node got
/// to.** The board drops the connection after staging a chunk and before
/// replying, so the client cannot know that chunk landed; the first run fails
/// saying how to resume, and running the same command again finishes the
/// image without re-sending a byte the node already held.
#[tokio::test]
async fn push_resumes_after_a_dropped_connection() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(8 * CHUNK_LEN + 9);
    let (manifest, image_path) = sign(dir.path(), &image).await;
    let board = Arc::new(Mutex::new(Board {
        drop_after_writes: Some(3),
        ..Board::default()
    }));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let err = run_query(push(&manifest, &image_path), &endpoint, OutputFormat::Human)
        .await
        .expect_err("the connection dropped mid-push");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("run the same command again"),
        "{rendered}"
    );
    {
        let board = board.lock().unwrap();
        assert_eq!(board.staged.len(), 3 * CHUNK_LEN);
        assert!(!board.armed);
        assert_eq!(board.finishes, 0);
    }

    let rendered = run_query(push(&manifest, &image_path), &endpoint, OutputFormat::Json)
        .await
        .unwrap();
    let report: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(report["resumed_from"], 3 * CHUNK_LEN);
    assert_eq!(report["sent"], image.len() - 3 * CHUNK_LEN);
    assert_eq!(report["armed"], true);

    let board = board.lock().unwrap();
    assert_eq!(board.begins, vec![0, 3 * CHUNK_LEN as u32]);
    assert_eq!(board.staged, image);
    assert!(board.armed);
    // Every byte crossed exactly once: no chunk was staged twice.
    let mut expected = 0u32;
    for &(offset, len) in &board.writes {
        assert_eq!(offset, expected);
        expected += len as u32;
    }
    assert_eq!(expected as usize, image.len());
    // And on the wire, not only in what the mock kept: two `Begin`s, each chunk
    // once (the one whose reply was lost included), one `Finish`. A client
    // that re-sent the lost chunk would add a request here.
    assert_eq!(
        board.requests as usize,
        2 + image.len().div_ceil(CHUNK_LEN) + 1,
        "a request was repeated"
    );
}

/// **An image that does not match its manifest is refused before anything is
/// sent**: not one firmware request reaches the board.
#[tokio::test]
async fn push_refuses_an_image_that_is_not_the_one_signed() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(3 * CHUNK_LEN);
    let (manifest, image_path) = sign(dir.path(), &image).await;
    let mut tampered = image.clone();
    tampered[CHUNK_LEN] ^= 0x80;
    std::fs::write(&image_path, &tampered).unwrap();
    let board = Arc::new(Mutex::new(Board::default()));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let err = run_query(push(&manifest, &image_path), &endpoint, OutputFormat::Human)
        .await
        .expect_err("a tampered image must be refused");
    assert!(format!("{err:#}").contains("SHA-512"), "{err:#}");
    assert_eq!(board.lock().unwrap().requests, 0);
}

/// A board's refusal of the manifest — here, one signed by a key it does not
/// trust — is reported as the board's own reason, and nothing is staged.
#[tokio::test]
async fn push_reports_a_manifest_the_board_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(100);
    let (_, image_path) = sign(dir.path(), &image).await;
    let foreign = dir.path().join("foreign.manifest");
    let manifest = wayfinderctl::firmware::sign_manifest(
        &[0x11; 32],
        &image,
        BOARD,
        2,
        "v1.1.0",
        "abc",
        false,
    )
    .unwrap();
    std::fs::write(&foreign, manifest.to_proto().encode_to_vec()).unwrap();
    let board = Arc::new(Mutex::new(Board::default()));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let err = run_query(push(&foreign, &image_path), &endpoint, OutputFormat::Human)
        .await
        .expect_err("the board refuses an untrusted signature");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("bad signature"), "{rendered}");
    assert!(
        rendered.contains("the node did not accept the manifest"),
        "a refusal is the node's answer: {rendered}"
    );
    assert!(board.lock().unwrap().writes.is_empty());
}

/// **A `Begin` that never got an answer is not "the node did not accept the
/// manifest"**: nobody refused anything, the connection died, and the message
/// says it could not ask.
#[tokio::test]
async fn push_reports_a_begin_that_got_no_answer_as_a_transport_failure() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(100);
    let (manifest, image_path) = sign(dir.path(), &image).await;
    let board = Arc::new(Mutex::new(Board {
        drop_on_begin: true,
        ..Board::default()
    }));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let err = run_query(push(&manifest, &image_path), &endpoint, OutputFormat::Human)
        .await
        .expect_err("the connection dropped at Begin");

    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("could not ask the node to begin"),
        "{rendered}"
    );
    assert!(!rendered.contains("did not accept"), "{rendered}");
}

/// **A reply that disagrees with the chunk sent is the node being out of
/// step, and is reported as that** rather than as a lost connection: the
/// connection is fine, and running the command again resynchronises.
#[tokio::test]
async fn push_reports_a_wrong_length_reply_as_out_of_step() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(5 * CHUNK_LEN);
    let (manifest, image_path) = sign(dir.path(), &image).await;
    let board = Arc::new(Mutex::new(Board {
        misreport_after_writes: Some(2),
        ..Board::default()
    }));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let err = run_query(push(&manifest, &image_path), &endpoint, OutputFormat::Human)
        .await
        .expect_err("the node's reply disagrees with the chunk");

    let rendered = format!("{err:#}");
    assert!(rendered.contains("out of step"), "{rendered}");
    assert!(!rendered.contains("lost the connection"), "{rendered}");
    assert!(
        rendered.contains("run the same command again"),
        "{rendered}"
    );
}

/// `firmware status` shows the running build, probation, and the staged
/// session — the read an operator makes after a dropped push or a reset.
#[tokio::test]
async fn status_reports_the_running_build_and_the_staged_session() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(4 * CHUNK_LEN);
    let (manifest, image_path) = sign(dir.path(), &image).await;
    let board = Arc::new(Mutex::new(Board {
        drop_after_writes: Some(1),
        ..Board::default()
    }));
    let endpoint = spawn_board(Arc::clone(&board)).await;
    run_query(push(&manifest, &image_path), &endpoint, OutputFormat::Human)
        .await
        .expect_err("dropped after one chunk");

    let status = Command::Firmware(FirmwareCommand::Status);
    let human = run_query(status, &endpoint, OutputFormat::Human)
        .await
        .unwrap();
    assert!(human.contains("running: v1.0.0"), "{human}");
    assert!(human.contains("PROBATION"), "{human}");
    assert!(human.contains("v1.1.0"), "{human}");
    assert!(
        human.contains(&format!("{CHUNK_LEN}/{} bytes", image.len())),
        "{human}"
    );

    let json = run_query(
        Command::Firmware(FirmwareCommand::Status),
        &endpoint,
        OutputFormat::Json,
    )
    .await
    .unwrap();
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["staged_len"], CHUNK_LEN);
    assert_eq!(json["armed"], false);
}

/// **`sign` writes one bundle by default, and pushing it stages and arms the
/// image** exactly as the two-file form does.
#[tokio::test]
async fn a_signed_bundle_pushes_and_arms() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(3 * CHUNK_LEN + 5);
    let bundle = sign_bundle(dir.path(), &image).await;
    assert!(std::fs::read(&bundle).unwrap().starts_with(b"WFFW"));
    let board = Arc::new(Mutex::new(Board::default()));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let rendered = run_query(push_bundle(&bundle), &endpoint, OutputFormat::Human)
        .await
        .unwrap();
    assert!(rendered.contains("armed v1.1.0"), "{rendered}");
    let board = board.lock().unwrap();
    assert_eq!(board.staged, image);
    assert!(board.armed);
}

/// **A bundle whose image was altered is refused with nothing sent.**
#[tokio::test]
async fn a_tampered_bundle_is_refused_before_anything_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let image = image_of(2 * CHUNK_LEN);
    let bundle = sign_bundle(dir.path(), &image).await;
    let mut bytes = std::fs::read(&bundle).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80;
    std::fs::write(&bundle, bytes).unwrap();
    let board = Arc::new(Mutex::new(Board::default()));
    let endpoint = spawn_board(Arc::clone(&board)).await;

    let err = run_query(push_bundle(&bundle), &endpoint, OutputFormat::Human)
        .await
        .expect_err("a tampered bundle must be refused");
    assert!(format!("{err:#}").contains("SHA-512"), "{err:#}");
    assert_eq!(board.lock().unwrap().requests, 0);
}

/// `--manifest-only` keeps writing the bare manifest, which still decodes.
#[tokio::test]
async fn manifest_only_writes_the_bare_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let (manifest, _) = sign(dir.path(), &image_of(100)).await;
    let bytes = std::fs::read(manifest).unwrap();
    assert!(!bytes.starts_with(b"WFFW"));
    wayfinder_client::firmware::decode_manifest(&bytes).unwrap();
}
