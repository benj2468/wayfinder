//! The dashboard's firmware push, against a firmware-capable board.
//!
//! A host node has no firmware slot and answers every firmware request
//! "unsupported", so the push needs a board of its own to talk to. This is a
//! bare TLS acceptor speaking the management framing, with an in-memory model
//! of the node's half of the contract behind it (the same shape as
//! `wayfinder-ctl`'s `tests/firmware.rs`): staged bytes, strictly in-order
//! offsets, a re-sent last chunk as a no-op, a digest check at `Finish`, and
//! the reset after a successful `Finish` as a closed connection. It can also
//! drop the connection after staging a chunk and before replying — the case
//! where the client cannot know how far the node got, and so the case resume
//! has to get right.
//!
//! What is under test is the module the `#[server]` functions wrap
//! (`wayfinder_web::firmware`), driven through a static-mode
//! `NodeConnection` exactly as a request would drive it.

#![cfg(feature = "mock-node")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::Mutex;

use axum::body::Body;
use axum::http::Request;
use axum::http::StatusCode;
use futures::SinkExt;
use futures::StreamExt;
use http_body_util::BodyExt;
use prost::Message;
use sha2::Digest;
use sha2::Sha512;
use tokio::net::TcpListener;
use tokio_util::codec::Decoder;
use tokio_util::codec::LengthDelimitedCodec;
use tower::ServiceExt;
use wayfinder_auth::Keypair;
use wayfinder_client::Endpoint;
use wayfinder_client::Identity;
use wayfinder_client::firmware::CHUNK_LEN;
use wayfinder_fwupdate::BoardId;
use wayfinder_fwupdate::BuildId;
use wayfinder_fwupdate::FirmwareManifest;
use wayfinder_fwupdate::MANIFEST_FORMAT;
use wayfinder_protos::wayfinder::v1alpha::BeginFirmwareUpdateResponse;
use wayfinder_protos::wayfinder::v1alpha::BuildInfo;
use wayfinder_protos::wayfinder::v1alpha::Empty;
use wayfinder_protos::wayfinder::v1alpha::ErrorResponse;
use wayfinder_protos::wayfinder::v1alpha::FirmwareImageState;
use wayfinder_protos::wayfinder::v1alpha::GetFirmwareStatusResponse;
use wayfinder_protos::wayfinder::v1alpha::WayfinderRequest;
use wayfinder_protos::wayfinder::v1alpha::WayfinderResponse;
use wayfinder_protos::wayfinder::v1alpha::WriteFirmwareChunkResponse;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_request::Request as Req;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_response::Response;
use wayfinder_web::conn::NodeConnection;
use wayfinder_web::conn::Target;
use wayfinder_web::firmware;
use wayfinder_web::firmware::FinishOutcome;
use wayfinder_web::firmware::FirmwareStatusView;
use wayfinder_web::firmware::STEP_CHUNKS;

/// The firmware signing key the tests sign with, and the board trusts.
const SIGNING_SEED: [u8; 32] = [0x5e; 32];

/// The start of what a step or finish says when no push is pending. Matched as
/// a fragment so the tests pin the *meaning* ("no update is in progress")
/// rather than the advice that follows it.
const NO_PENDING: &str = "no update is in progress here";

/// The board number the mock answers to.
const BOARD: u32 = 0x52840;

/// The mock's TLS identity; the dashboard presents the same seed (self-key).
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
    /// Firmware requests of any kind that arrived — zero means the dashboard
    /// refused before sending anything.
    requests: u32,
    /// Drop the connection, after staging the chunk, once this many chunks
    /// have been staged in total. Cleared when it fires, so it happens once.
    drop_after_writes: Option<usize>,
    /// Refuse the next chunk once this many have been staged in total, with a
    /// well-formed error: the node answered, and said no.
    refuse_after_writes: Option<usize>,
    /// Answer the chunk that brings the total to this many with a staged
    /// length one byte short of the truth: a node that is out of step.
    misreport_after_writes: Option<usize>,
    /// Refuse `Finish` with this reason, as a digest the node does not
    /// recognise would be.
    finish_refusal: Option<String>,
    /// Close the connection on `Finish` without replying; the image is armed
    /// first when `arm_before_dropping` is set.
    drop_on_finish: bool,
    /// Whether `drop_on_finish` happens after the image was armed (the reset's
    /// reply lost) or before (the request lost).
    arm_before_dropping: bool,
    /// Answer `Begin` with a staged length past the image's own.
    begin_overreport: Option<u32>,
    /// Refuse a status request with this reason (not the host's "unsupported").
    status_refusal: Option<String>,
    /// Close every new connection before the handshake: a node that is gone.
    refuse_connections: bool,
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

/// The image length a session's manifest signs, or zero with no session.
fn manifest_len(manifest: &Option<FirmwareManifest>) -> u32 {
    manifest.as_ref().map_or(0, |m| m.image_len)
}

/// A refusal, as a board's management arm answers one.
fn refuse(message: impl Into<String>) -> Response {
    Response::Error(ErrorResponse {
        message: message.into(),
    })
}

impl Board {
    /// Serve one request the way a board's firmware slot would.
    fn handle(&mut self, request: Req) -> Outcome {
        self.requests += 1;
        match request {
            Req::BeginFirmwareUpdate(begin) => {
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
                if let Some(over) = self.begin_overreport {
                    return Outcome::Reply(Response::BeginFirmwareUpdate(
                        BeginFirmwareUpdateResponse {
                            staged_len: manifest_len(&self.manifest) + over,
                        },
                    ));
                }
                Outcome::Reply(Response::BeginFirmwareUpdate(BeginFirmwareUpdateResponse {
                    staged_len,
                }))
            }
            Req::WriteFirmwareChunk(chunk) => {
                if self.manifest.is_none() {
                    return Outcome::Reply(refuse("no update in progress"));
                }
                if chunk.data.len() > CHUNK_LEN {
                    return Outcome::Reply(refuse("chunk over 2 KiB"));
                }
                if self.refuse_after_writes == Some(self.writes.len()) {
                    return Outcome::Reply(refuse("flash write failed"));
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
            Req::FinishFirmwareUpdate(_) => {
                self.finishes += 1;
                if let Some(reason) = &self.finish_refusal {
                    return Outcome::Reply(refuse(reason.clone()));
                }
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
                if self.drop_on_finish {
                    self.armed = self.arm_before_dropping;
                    return Outcome::Drop;
                }
                self.armed = true;
                Outcome::ReplyThenReset(Response::Empty(Empty {}))
            }
            Req::GetFirmwareStatus(_) => {
                if let Some(reason) = &self.status_refusal {
                    return Outcome::Reply(refuse(reason.clone()));
                }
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

/// Spawn the mock board and return a dashboard connection to it.
async fn spawn_board(board: Arc<Mutex<Board>>) -> Arc<NodeConnection> {
    let acceptor =
        tokio_rustls::TlsAcceptor::from(wayfinder_server::server_config(&NODE_SEED).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            if board.lock().unwrap().refuse_connections {
                drop(tcp);
                continue;
            }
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
    Arc::new(NodeConnection::new(Target::Tls(Endpoint {
        addr: addr.into(),
        node_key: Keypair::from_seed(&NODE_SEED).ed_pubkey(),
        identity: Identity {
            seed: NODE_SEED,
            cert: Vec::new(),
        },
    })))
}

/// An image of `len` bytes that is not periodic at the chunk size, so a chunk
/// staged at the wrong offset changes the digest.
fn image_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// The encoded manifest `firmware sign` would write for `image`.
fn manifest_for(image: &[u8]) -> Vec<u8> {
    let mut manifest = FirmwareManifest {
        format: MANIFEST_FORMAT,
        board: BoardId::new(BOARD),
        image_len: image.len() as u32,
        image_sha512: Sha512::digest(image).into(),
        build: BuildId {
            version: "v1.1.0".try_into().unwrap(),
            commit: "0123456789abcdef".try_into().unwrap(),
            dirty: false,
        },
        security_version: 2,
        signature: [0; 64],
    };
    manifest.sign(&Keypair::from_seed(&SIGNING_SEED));
    manifest.to_proto().encode_to_vec()
}

/// The `.wffw` bundle `firmware sign` would write for `image`.
fn bundle_for(image: &[u8]) -> Vec<u8> {
    wayfinder_client::firmware::encode_bundle(&manifest_for(image), image)
}

/// Drive `step` until the image is whole, returning how many steps it took.
async fn step_to_the_end(conn: &NodeConnection, push: u64) -> usize {
    let mut steps = 0;
    loop {
        let progress = firmware::step(conn, push).await.unwrap();
        steps += 1;
        if progress.staged == progress.image_len {
            return steps;
        }
    }
}

/// Stage `image` as a push and step it to the end, returning the push's id.
async fn staged_whole(conn: &NodeConnection, image: &[u8]) -> u64 {
    let summary = firmware::stage(conn, manifest_for(image), image.to_vec())
        .await
        .unwrap();
    step_to_the_end(conn, summary.push_id).await;
    summary.push_id
}

/// **Two installs on one connection never mix their chunks.** `stage` for
/// image B racing a `step` of image A used to be able to win the lock and send
/// `Begin(B)` between A's `take_push` and its chunk, so A's chunk was written
/// into B's fresh session and resume kept building on a wrong prefix. Each
/// operation now runs alone, and whichever order they land in, what the node
/// ends up staging is B and only B.
#[tokio::test]
async fn interleaved_installs_never_mix_their_chunks() {
    for _ in 0..8 {
        let board = Arc::new(Mutex::new(Board::default()));
        let conn = spawn_board(Arc::clone(&board)).await;
        let a = image_of(4 * CHUNK_LEN + 11);
        let b = image_of(3 * CHUNK_LEN + 5)
            .into_iter()
            .map(|byte| byte ^ 0x5a)
            .collect::<Vec<u8>>();
        let first = firmware::stage(&conn, manifest_for(&a), a.clone())
            .await
            .unwrap();

        let (stepped, second) = tokio::join!(
            firmware::step(&conn, first.push_id),
            firmware::stage(&conn, manifest_for(&b), b.clone()),
        );
        let second = second.unwrap();
        if let Err(e) = stepped {
            assert!(
                format!("{e:#}").contains("another install replaced this one"),
                "{e:#}"
            );
        }

        step_to_the_end(&conn, second.push_id).await;
        firmware::finish(&conn, second.push_id).await.unwrap();
        let board = board.lock().unwrap();
        assert_eq!(board.staged, b, "the node holds B, with none of A in it");
        assert!(board.armed);
    }
}

/// **A step or finish carrying the id of a replaced push is refused**, and
/// does not disturb the push that replaced it: the node receives no chunk of
/// the old image, and the new push carries on.
#[tokio::test]
async fn a_stale_push_id_is_refused_and_leaves_the_current_push_alone() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let a = image_of(2 * CHUNK_LEN);
    let b = image_of(2 * CHUNK_LEN + 9);
    let first = firmware::stage(&conn, manifest_for(&a), a).await.unwrap();
    let second = firmware::stage(&conn, manifest_for(&b), b.clone())
        .await
        .unwrap();
    assert_ne!(first.push_id, second.push_id);

    let err = firmware::step(&conn, first.push_id).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("another install replaced this one"),
        "{err:#}"
    );
    let err = firmware::finish(&conn, first.push_id).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("another install replaced this one"),
        "{err:#}"
    );
    assert!(board.lock().unwrap().writes.is_empty(), "nothing of A sent");
    assert_eq!(board.lock().unwrap().finishes, 0);

    step_to_the_end(&conn, second.push_id).await;
    firmware::finish(&conn, second.push_id).await.unwrap();
    assert_eq!(board.lock().unwrap().staged, b);
}

/// **A node that refuses a chunk mid-step is not a lost node.** The error
/// names the byte and the node's reason, the connection stays up, and nothing
/// is left pending.
#[tokio::test]
async fn a_refused_chunk_names_the_byte_and_keeps_the_connection() {
    let board = Arc::new(Mutex::new(Board {
        refuse_after_writes: Some(3),
        ..Board::default()
    }));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(6 * CHUNK_LEN);
    let summary = firmware::stage(&conn, manifest_for(&image), image)
        .await
        .unwrap();

    let err = firmware::step(&conn, summary.push_id).await.unwrap_err();

    let text = format!("{err:#}");
    assert!(
        text.contains(&format!("byte {}", 3 * CHUNK_LEN)),
        "the byte reached inside the step, not where the step began: {text}"
    );
    assert!(text.contains("flash write failed"), "{text}");
    assert!(!text.contains("lost"), "a refusal is an answer: {text}");
    assert!(conn.is_connected());
    let err = firmware::step(&conn, summary.push_id).await.unwrap_err();
    assert!(format!("{err:#}").contains(NO_PENDING), "{err:#}");
}

/// **A node whose reply disagrees with what was sent is out of step, not
/// gone**: reported as that, with the byte reached inside the step, and staging
/// again resynchronises from what the node really holds.
#[tokio::test]
async fn a_wrong_length_reply_is_out_of_step_and_a_restage_resyncs() {
    let board = Arc::new(Mutex::new(Board {
        misreport_after_writes: Some(2),
        ..Board::default()
    }));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(5 * CHUNK_LEN);
    let manifest = manifest_for(&image);
    let summary = firmware::stage(&conn, manifest.clone(), image.clone())
        .await
        .unwrap();

    let err = firmware::step(&conn, summary.push_id).await.unwrap_err();

    let text = format!("{err:#}");
    assert!(text.contains("out of step"), "{text}");
    assert!(
        text.contains(&format!("ending at {}", 2 * CHUNK_LEN)),
        "{text}"
    );
    assert!(text.contains("again"), "says how to recover: {text}");
    assert!(!text.contains("lost"), "{text}");
    assert!(conn.is_connected());

    let resumed = firmware::stage(&conn, manifest, image.clone())
        .await
        .unwrap();
    assert_eq!(resumed.resumed_from as usize, 2 * CHUNK_LEN);
    step_to_the_end(&conn, resumed.push_id).await;
    firmware::finish(&conn, resumed.push_id).await.unwrap();
    assert_eq!(board.lock().unwrap().staged, image);
}

/// **A refusal at `Finish` is the node's answer**: "did not arm" with its
/// reason, the connection stays up, and the push is cleared.
#[tokio::test]
async fn a_refusal_at_finish_says_it_did_not_arm_and_clears_the_push() {
    let board = Arc::new(Mutex::new(Board {
        finish_refusal: Some("digest mismatch".into()),
        ..Board::default()
    }));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(2 * CHUNK_LEN);
    let push = staged_whole(&conn, &image).await;

    let err = firmware::finish(&conn, push).await.unwrap_err();

    let text = format!("{err:#}");
    assert!(text.contains("did not arm"), "{text}");
    assert!(text.contains("digest mismatch"), "{text}");
    assert!(conn.is_connected());
    let err = firmware::finish(&conn, push).await.unwrap_err();
    assert!(format!("{err:#}").contains(NO_PENDING), "{err:#}");
}

/// **A lost reply to `Finish` is "may have armed", whether or not it did.**
/// The connection died after `Finish` was sent, so neither outcome can be
/// ruled out from here; the browser then waits for the node and asks it.
#[tokio::test]
async fn a_finish_whose_reply_is_lost_may_have_armed() {
    for armed in [true, false] {
        let board = Arc::new(Mutex::new(Board {
            drop_on_finish: true,
            arm_before_dropping: armed,
            ..Board::default()
        }));
        let conn = spawn_board(Arc::clone(&board)).await;
        let image = image_of(2 * CHUNK_LEN);
        let push = staged_whole(&conn, &image).await;

        let outcome = firmware::finish(&conn, push).await.unwrap();

        assert!(
            matches!(outcome, FinishOutcome::MaybeArmed { .. }),
            "armed={armed}: {outcome:?}"
        );
        assert_eq!(board.lock().unwrap().armed, armed);
        assert_eq!(board.lock().unwrap().finishes, 1);
    }
}

/// **A `Finish` that never reached the node says exactly that.** The node is
/// unreachable when the request would go out, so nothing was sent and nothing
/// was armed: a plain, retryable error, not "may have armed".
#[tokio::test]
async fn a_finish_that_could_not_connect_was_never_sent() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(2 * CHUNK_LEN);
    let push = staged_whole(&conn, &image).await;
    // Lose the connection, then make the node unreachable.
    conn.run(async |_| -> anyhow::Result<()> { anyhow::bail!("the cable moved") })
        .await
        .unwrap_err();
    board.lock().unwrap().refuse_connections = true;

    let err = firmware::finish(&conn, push).await.unwrap_err();

    let text = format!("{err:#}");
    assert!(text.contains("nothing was armed"), "{text}");
    assert_eq!(board.lock().unwrap().finishes, 0, "never sent");
    assert!(!board.lock().unwrap().armed);
}

/// **A new stage really replaces a pending push**, even when the node then
/// refuses it or the local check does: a half-matching push must not linger
/// behind a failed restage.
#[tokio::test]
async fn a_restage_the_node_refuses_leaves_nothing_pending() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(2 * CHUNK_LEN);
    let first = firmware::stage(&conn, manifest_for(&image), image.clone())
        .await
        .unwrap();
    // The node refuses this one: signed by a key it does not trust.
    let mut untrusted = FirmwareManifest::from_proto(
        &wayfinder_protos::wayfinder::v1alpha::FirmwareManifest::decode(
            manifest_for(&image).as_slice(),
        )
        .unwrap(),
    )
    .unwrap();
    untrusted.sign(&Keypair::from_seed(&[1; 32]));
    firmware::stage(&conn, untrusted.to_proto().encode_to_vec(), image.clone())
        .await
        .unwrap_err();

    let err = firmware::step(&conn, first.push_id).await.unwrap_err();
    assert!(format!("{err:#}").contains(NO_PENDING), "{err:#}");

    // And a restage the local check refuses does the same.
    let again = firmware::stage(&conn, manifest_for(&image), image.clone())
        .await
        .unwrap();
    let mut wrong = image.clone();
    wrong[0] ^= 1;
    firmware::stage(&conn, manifest_for(&image), wrong)
        .await
        .unwrap_err();
    let err = firmware::step(&conn, again.push_id).await.unwrap_err();
    assert!(format!("{err:#}").contains(NO_PENDING), "{err:#}");
}

/// **A node that already holds the whole image needs no chunks**: staging
/// resumes at the end, a step sends nothing, and `finish` arms.
#[tokio::test]
async fn resuming_a_complete_image_sends_nothing_and_arms() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(3 * CHUNK_LEN + 1);
    staged_whole(&conn, &image).await;
    let writes = board.lock().unwrap().writes.len();

    let summary = firmware::stage(&conn, manifest_for(&image), image.clone())
        .await
        .unwrap();
    assert_eq!(summary.resumed_from as usize, image.len());
    let progress = firmware::step(&conn, summary.push_id).await.unwrap();
    assert_eq!(progress.staged, progress.image_len);
    firmware::finish(&conn, summary.push_id).await.unwrap();

    assert_eq!(board.lock().unwrap().writes.len(), writes, "zero writes");
    assert!(board.lock().unwrap().armed);
}

/// **A node claiming more than the image is not staging this image**, and
/// staging is refused with nothing left pending.
#[tokio::test]
async fn a_node_reporting_more_than_the_image_is_refused() {
    let board = Arc::new(Mutex::new(Board {
        begin_overreport: Some(5),
        ..Board::default()
    }));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(CHUNK_LEN);

    let err = firmware::stage(&conn, manifest_for(&image), image)
        .await
        .unwrap_err();

    assert!(
        format!("{err:#}").contains("it is not staging this image"),
        "{err:#}"
    );
    let err = firmware::step(&conn, 1).await.unwrap_err();
    assert!(format!("{err:#}").contains(NO_PENDING), "{err:#}");
}

/// **A status refusal that is not "unsupported" is an error**, and the
/// connection stays up: the node answered.
#[tokio::test]
async fn a_status_refusal_other_than_unsupported_is_an_error_without_a_reconnect() {
    let board = Arc::new(Mutex::new(Board {
        status_refusal: Some("flash busy".into()),
        ..Board::default()
    }));
    let conn = spawn_board(board).await;

    let err = firmware::status(&conn).await.unwrap_err();

    assert!(format!("{err:#}").contains("flash busy"), "{err:#}");
    assert!(conn.is_connected());
}

/// **A whole push stages the image in order, in bounded steps, and arms it.**
/// The board resets after `Finish`; the push still reports success, and the
/// pending push is gone afterwards.
#[tokio::test]
async fn a_push_stages_every_chunk_in_order_and_arms_the_image() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(5 * CHUNK_LEN + 123);

    let summary = firmware::stage(&conn, manifest_for(&image), image.clone())
        .await
        .unwrap();
    assert_eq!(summary.image_len as usize, image.len());
    assert_eq!(summary.resumed_from, 0);
    assert_eq!(summary.version, "v1.1.0");
    assert_eq!(summary.board, BOARD);
    assert_eq!(summary.security_version, 2);

    step_to_the_end(&conn, summary.push_id).await;
    assert_eq!(
        firmware::finish(&conn, summary.push_id).await.unwrap(),
        FinishOutcome::Armed
    );

    {
        let board = board.lock().unwrap();
        assert!(board.armed);
        assert_eq!(board.staged, image);
        assert_eq!(board.finishes, 1);
        let offsets: Vec<u32> = board.writes.iter().map(|(offset, _)| *offset).collect();
        let expected: Vec<u32> = (0..6).map(|i| (i * CHUNK_LEN) as u32).collect();
        assert_eq!(offsets, expected, "chunks go in order, each once");
        assert!(board.writes.iter().all(|(_, len)| *len <= CHUNK_LEN));
    }

    let err = firmware::step(&conn, summary.push_id).await.unwrap_err();
    assert!(
        format!("{err:#}").contains(NO_PENDING),
        "no pending push after finishing: {err:#}"
    );
}

/// **A bundle pushes and arms exactly as the two-file form does**, sharing
/// everything after the job is built.
#[tokio::test]
async fn a_bundle_stages_and_arms_the_image() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(3 * CHUNK_LEN + 17);

    let summary = firmware::stage_bundle(&conn, bundle_for(&image))
        .await
        .unwrap();
    assert_eq!(summary.image_len as usize, image.len());
    assert_eq!(summary.version, "v1.1.0");
    step_to_the_end(&conn, summary.push_id).await;
    firmware::finish(&conn, summary.push_id).await.unwrap();

    let board = board.lock().unwrap();
    assert!(board.armed);
    assert_eq!(board.staged, image);
}

/// **A bundle whose image is not the one its manifest signed sends nothing**,
/// and nor does a file that is not a bundle.
#[tokio::test]
async fn a_mismatched_bundle_is_refused_before_anything_is_sent() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(2 * CHUNK_LEN);
    let mut tampered = image.clone();
    tampered[7] ^= 1;
    let bundle = wayfinder_client::firmware::encode_bundle(&manifest_for(&image), &tampered);

    let err = firmware::stage_bundle(&conn, bundle).await.unwrap_err();
    assert!(format!("{err:#}").contains("SHA-512"), "{err:#}");
    let err = firmware::stage_bundle(&conn, vec![1; 40])
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("not a firmware bundle"),
        "{err:#}"
    );

    assert_eq!(board.lock().unwrap().requests, 0, "nothing was sent");
    assert!(!conn.is_connected(), "nor was a connection opened");
}

/// **A single step sends at most the bounded number of chunks**, so the
/// connection's lock is handed back to the dashboard's poll between steps
/// rather than held for a whole image.
#[tokio::test]
async fn one_step_sends_a_bounded_number_of_chunks() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of((STEP_CHUNKS * 3) * CHUNK_LEN);

    let summary = firmware::stage(&conn, manifest_for(&image), image.clone())
        .await
        .unwrap();
    let progress = firmware::step(&conn, summary.push_id).await.unwrap();

    assert_eq!(board.lock().unwrap().writes.len(), STEP_CHUNKS);
    assert_eq!(progress.staged as usize, STEP_CHUNKS * CHUNK_LEN);
    assert_eq!(progress.image_len as usize, image.len());
    assert_eq!(
        step_to_the_end(&conn, summary.push_id).await,
        2,
        "the other two thirds"
    );
}

/// **The wrong image never reaches the node.** A manifest signed over other
/// bytes is refused locally, before any request is sent: staged wrong bytes
/// plus resume semantics would wedge the node.
#[tokio::test]
async fn a_mismatched_image_is_refused_before_anything_is_sent() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(3 * CHUNK_LEN);
    let mut wrong = image.clone();
    wrong[100] ^= 1;

    let err = firmware::stage(&conn, manifest_for(&image), wrong)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("SHA-512"), "{err:#}");

    let err = firmware::stage(&conn, vec![0xff; 9], image.clone())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("not a firmware manifest"),
        "{err:#}"
    );

    assert_eq!(board.lock().unwrap().requests, 0, "nothing was sent");
    assert!(!conn.is_connected(), "nor was a connection opened");
}

/// **A transfer that drops mid-push resumes from what the node holds**, each
/// chunk crossing the link once: the failed step clears the pending push, and
/// staging the same files again reads the node's staged length off `Begin`.
#[tokio::test]
async fn a_dropped_push_resumes_from_the_nodes_staged_length() {
    let board = Arc::new(Mutex::new(Board {
        // The chunk is staged, and the reply never leaves.
        drop_after_writes: Some(3),
        ..Board::default()
    }));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(10 * CHUNK_LEN + 7);
    let manifest = manifest_for(&image);

    let first = firmware::stage(&conn, manifest.clone(), image.clone())
        .await
        .unwrap();
    firmware::step(&conn, first.push_id).await.unwrap_err();
    let err = firmware::step(&conn, first.push_id).await.unwrap_err();
    assert!(
        format!("{err:#}").contains(NO_PENDING),
        "a failed step leaves nothing pending: the browser re-stages: {err:#}"
    );

    let summary = firmware::stage(&conn, manifest, image.clone())
        .await
        .unwrap();
    assert_eq!(
        summary.resumed_from as usize,
        3 * CHUNK_LEN,
        "the node kept the chunk it staged before the drop"
    );
    step_to_the_end(&conn, summary.push_id).await;
    firmware::finish(&conn, summary.push_id).await.unwrap();

    let board = board.lock().unwrap();
    assert!(board.armed);
    assert_eq!(board.staged, image);
    let offsets: Vec<u32> = board.writes.iter().map(|(offset, _)| *offset).collect();
    let expected: Vec<u32> = (0..11).map(|i| (i * CHUNK_LEN) as u32).collect();
    assert_eq!(offsets, expected, "every chunk was sent exactly once");
    assert_eq!(board.begins, vec![0, (3 * CHUNK_LEN) as u32]);
}

/// A node that refuses the manifest says why, and the connection stays up: a
/// refusal is an answer, not a lost node.
#[tokio::test]
async fn a_refused_manifest_reports_the_nodes_reason_and_keeps_the_connection() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(CHUNK_LEN);
    // Signed by a key the board does not trust.
    let mut manifest = FirmwareManifest::from_proto(
        &wayfinder_protos::wayfinder::v1alpha::FirmwareManifest::decode(
            manifest_for(&image).as_slice(),
        )
        .unwrap(),
    )
    .unwrap();
    manifest.sign(&Keypair::from_seed(&[1; 32]));

    let err = firmware::stage(&conn, manifest.to_proto().encode_to_vec(), image)
        .await
        .unwrap_err();

    assert!(format!("{err:#}").contains("bad signature"), "{err:#}");
    assert!(conn.is_connected(), "a refusal does not drop the node");
}

/// `finish` before the image is whole is refused, and says so.
#[tokio::test]
async fn finishing_an_unfinished_push_is_refused() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(Arc::clone(&board)).await;
    let image = image_of(STEP_CHUNKS * 2 * CHUNK_LEN);
    let summary = firmware::stage(&conn, manifest_for(&image), image)
        .await
        .unwrap();
    firmware::step(&conn, summary.push_id).await.unwrap();

    let err = firmware::finish(&conn, summary.push_id).await.unwrap_err();

    assert!(format!("{err:#}").contains("not fully staged"), "{err:#}");
    assert!(!board.lock().unwrap().armed);
    assert_eq!(board.lock().unwrap().finishes, 0, "never asked the node");
}

/// Status is whatever the board reports, passed through.
#[tokio::test]
async fn status_passes_through_what_a_board_reports() {
    let board = Arc::new(Mutex::new(Board::default()));
    let conn = spawn_board(board).await;

    let FirmwareStatusView::Status(status) = firmware::status(&conn).await.unwrap() else {
        panic!("a firmware-capable board reports a status");
    };

    assert_eq!(status.running.unwrap().version, "v1.0.0");
    assert_eq!(status.image_state, FirmwareImageState::Probation as i32);
}

/// **A host node answers "unsupported", and that is a state rather than a
/// failure**: the view says so, and the connection is not dropped — a dropped
/// client would log a misleading "cannot reach the node" warning every time
/// someone opened the tab on a host.
#[tokio::test]
async fn a_host_node_is_unsupported_and_stays_connected() {
    let conn = common::serve_mock_node().await;

    let view = firmware::status(&conn).await.unwrap();

    assert_eq!(view, FirmwareStatusView::Unsupported);
    assert!(conn.is_connected());
}

/// **A megabyte image gets through the real router.** axum caps a request body
/// at 2 MiB unless told otherwise, and this one is up to four megabytes of JSON: the
/// route has to lift the limit, or `server_fn` refuses it as "length limit
/// exceeded" before the function runs. The host answers "unsupported", which
/// is a refusal *from the node* — proof the body was decoded, the local check
/// passed and the request reached the Begin.
#[tokio::test]
async fn a_megabyte_upload_reaches_the_node_through_the_router() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );
    let image = image_of(1024 * 1024);
    let body = serde_json::json!({
        "manifest": manifest_for(&image),
        "image": image,
    })
    .to_string();
    assert!(body.len() > 2 * 1024 * 1024, "past a 2 MiB default limit");

    let (status, text) = post(app, wayfinder_web::server::FIRMWARE_UPLOAD_PATH, body).await;

    assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert!(
        text.contains("firmware updates are not served"),
        "the node's own refusal came back: {status} {text}"
    );
}

/// **A megabyte bundle gets through the router at its own endpoint**, past the
/// same 2 MiB default the two-file upload needed lifted.
#[tokio::test]
async fn a_megabyte_bundle_reaches_the_node_through_the_router() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );
    let image = image_of(1024 * 1024);
    let body = serde_json::json!({ "bundle": bundle_for(&image) }).to_string();
    assert!(body.len() > 2 * 1024 * 1024, "past a 2 MiB default limit");

    let (status, text) = post(app, wayfinder_web::server::FIRMWARE_BUNDLE_PATH, body).await;

    assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert!(
        text.contains("firmware updates are not served"),
        "the node's own refusal came back: {status} {text}"
    );
}

/// **The raised limit is the upload's alone.** The unauthenticated sign-in
/// endpoint keeps axum's 2 MiB default, so lifting it for an image does not
/// let anyone who can reach the port make the dashboard buffer sixteen
/// megabytes.
#[tokio::test]
async fn other_routes_keep_the_default_body_limit() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );
    let oversized = format!("username={}&totp_code=1", "a".repeat(3 * 1024 * 1024));

    let (_, text) = post(app, "/api/login", oversized).await;

    assert!(text.contains("length limit exceeded"), "{text}");
}

/// **The limit is lifted for a request that has a node to talk to, and only
/// that far.** A body past the upload's own ceiling is refused on the upload
/// path, so raising the limit is not removing it.
#[tokio::test]
async fn a_body_over_the_upload_limit_is_refused_on_the_upload_path() {
    let conn = common::serve_mock_node().await;
    let app = wayfinder_web::server::build_router(
        common::test_leptos_options(),
        common::static_access(conn),
        common::test_hosts(),
    );
    let oversized = "0".repeat(wayfinder_web::server::FIRMWARE_UPLOAD_LIMIT + 1);

    let (_, text) = post(app, wayfinder_web::server::FIRMWARE_UPLOAD_PATH, oversized).await;

    assert!(text.contains("length limit exceeded"), "{text}");
}

/// **Nobody is buffered sixteen megabytes before they have signed in.** In
/// login mode a request with no session has no node to talk to, so the upload
/// path keeps axum's default limit for it like any other route; the limit is
/// lifted only once a session resolves.
#[tokio::test]
async fn an_upload_with_no_session_keeps_the_default_limit() {
    let app = common::login_router().await;
    let large = "0".repeat(3 * 1024 * 1024);

    let (_, text) = post(app, wayfinder_web::server::FIRMWARE_UPLOAD_PATH, large).await;

    assert!(text.contains("length limit exceeded"), "{text}");
}

/// POST `body` to `path` as the dashboard's own page would, returning the
/// status and the body text.
async fn post(app: axum::Router, path: &str, body: String) -> (StatusCode, String) {
    let content_type = if path == wayfinder_web::server::FIRMWARE_UPLOAD_PATH
        || path == wayfinder_web::server::FIRMWARE_BUNDLE_PATH
    {
        "application/json"
    } else {
        "application/x-www-form-urlencoded"
    };
    let response = app
        .oneshot(
            Request::post(path)
                .header("content-type", content_type)
                .header("origin", format!("http://{}", common::TEST_LISTEN))
                .header("sec-fetch-site", "same-origin")
                .header("host", common::TEST_LISTEN)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let text = String::from_utf8_lossy(&response.into_body().collect().await.unwrap().to_bytes())
        .into_owned();
    (status, text)
}
