//! Installing signed firmware from the dashboard, over the node's management
//! API (design 31 §3.3).
//!
//! The dashboard does what `wayfinderctl firmware push` does, with the same
//! checks and the same node-side contract, through the primitives
//! `wayfinder_client::firmware` shares between them. What differs is pacing.
//!
//! # Why a push is driven by the browser, a step at a time
//!
//! [`NodeConnection::run`](crate::conn::NodeConnection::run) holds the one
//! connection's lock for the whole closure, and the dashboard's
//! once-a-second poll goes through the same lock. A whole image inside one
//! `run` would freeze every tab for as long as the transfer takes — over
//! `--serial` to an nRF board that is a minute or more. So the push is cut into
//! bounded pieces the browser asks for in turn:
//!
//! * [`stage`] (or [`stage_bundle`], for the one-file `.wffw` form) checks the
//!   image against its manifest and sends `Begin`;
//! * [`step`] sends at most [`STEP_CHUNKS`] chunks and hands the lock back;
//! * [`finish`] sends `Finish`.
//!
//! Between steps the poll gets its turn. The push in progress lives on the
//! [`NodeConnection`](crate::conn::NodeConnection), so it is scoped to the
//! credential that uploaded it.
//!
//! # One operation at a time, and a push has an id
//!
//! Handing the connection back between steps would let a *different* install
//! slip in: `stage` for image B sending `Begin(B)` after a step has taken A's
//! push but before it sends A's chunk would put A's bytes into B's fresh
//! session, and resume would keep building on that wrong prefix. So each
//! operation holds a per-connection lock for its whole run (the connection's
//! client lock is still released between steps, which is all the poll needs),
//! and every push carries an id: [`stage`] returns it in [`StageSummary`],
//! and [`step`] and [`finish`] refuse an id that is no longer the pending
//! push's rather than act on whichever push happens to be there.
//!
//! # Failing is resuming
//!
//! A step that errors clears the pending push, and the browser's retry is
//! [`stage`] again with the same files. `Begin` answers with how many bytes the
//! node holds, so nothing about progress is remembered on this side and nothing
//! can disagree with the node.
//!
//! # The wrong image never leaves
//!
//! [`stage`] runs the length and SHA-512 check *before* any request. Staged
//! wrong bytes plus resume semantics would wedge the node on a session it
//! cannot finish, so the check is not left to `Finish`.
//!
//! The types here cross the wire, so the browser needs them; everything that
//! speaks to a node is `ssr`-only.

use serde::Deserialize;
use serde::Serialize;
use wayfinder_protos::wayfinder::v1alpha::GetFirmwareStatusResponse;

/// How many chunks one [`step`] sends.
///
/// A step is `STEP_CHUNKS` × `CHUNK_LEN` bytes, 16 KiB at eight 2 KiB chunks:
/// over a serial link that is a few seconds at worst, which is how long the
/// dashboard's poll may be made to wait, and over TLS it is imperceptible.
pub const STEP_CHUNKS: usize = 8;

/// What [`stage`] learned: the image about to be sent, as its manifest signs
/// it, and where the node says to start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSummary {
    /// Names this push. [`step`] and [`finish`] must be given it back, so a
    /// call made for a push that another install has since replaced is
    /// refused instead of acting on the replacement.
    pub push_id: u64,
    /// The image's length in bytes.
    pub image_len: u32,
    /// Bytes the node already held for this manifest; non-zero on a resume.
    pub resumed_from: u32,
    /// The image's version string, as signed.
    pub version: String,
    /// The commit the image was built from, as signed.
    pub commit: String,
    /// Whether the image was built from a tree with uncommitted changes.
    pub dirty: bool,
    /// The board the image is signed for.
    pub board: u32,
    /// The image's anti-rollback level.
    pub security_version: u32,
}

/// How far a push has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushProgress {
    /// Bytes of the image the node reports staged.
    pub staged: u32,
    /// The image's length in bytes.
    pub image_len: u32,
}

/// How [`finish`] ended, when it ended without a refusal.
///
/// A refusal, or a `Finish` that was never sent, is an error. What is left is
/// two outcomes the browser must treat differently: the node said it armed the
/// image, or the connection died after `Finish` went out and nobody can say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FinishOutcome {
    /// The node verified the image and armed it.
    Armed,
    /// `Finish` was sent and the connection then died before a reply.
    ///
    /// A node resets about half a second after it arms, so this is also what
    /// a *successful* finish looks like when the reset beats the reply. The
    /// node may or may not have armed; the only way to know is to ask it once
    /// it is back.
    MaybeArmed {
        /// The transport failure, for the operator.
        reason: String,
    },
}

/// What the Firmware tab's status panel shows.
///
/// A host node is a state, not an error: it answers every firmware request
/// with a fixed refusal, and a tab that rendered that as a failure would be
/// reporting a healthy node as broken.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(
    clippy::large_enum_variant,
    reason = "one transient value per fetch, matched on immediately; boxing it would only \
              make every construction and pattern carry a box for no saving"
)]
pub enum FirmwareStatusView {
    /// The node has no firmware slot; it updates through its package or Nix.
    Unsupported,
    /// What the node reports.
    Status(GetFirmwareStatusResponse),
}

#[cfg(feature = "ssr")]
pub use ssr::finish;
#[cfg(feature = "ssr")]
pub use ssr::stage;
#[cfg(feature = "ssr")]
pub use ssr::stage_bundle;
#[cfg(feature = "ssr")]
pub use ssr::status;
#[cfg(feature = "ssr")]
pub use ssr::step;

#[cfg(feature = "ssr")]
mod ssr {
    use anyhow::bail;
    use tracing::info;
    use tracing::warn;
    use wayfinder_client::ServerError;
    use wayfinder_client::firmware::OutOfStep;
    use wayfinder_client::firmware::PushJob;
    use wayfinder_protos::service::FIRMWARE_UNSUPPORTED;

    use super::FinishOutcome;
    use super::FirmwareStatusView;
    use super::PushProgress;
    use super::STEP_CHUNKS;
    use super::StageSummary;
    use crate::conn::NodeConnection;
    use crate::conn::NotConnected;
    use crate::conn::PendingPush;

    /// What to tell somebody whose push is no longer pending.
    const NO_PENDING: &str = "no update is in progress here; choose the update file again";

    /// What to tell somebody whose push was replaced by another install.
    const REPLACED: &str = "another install replaced this one; choose the manifest and image again";

    /// Take the pending push if it is the one `push_id` names.
    ///
    /// A push that is pending but has a different id is *put back*: it belongs
    /// to a newer install, and the caller holding the old id must not clear it
    /// by failing. That put-back cannot race with another operation, because
    /// every caller holds the connection's firmware lock.
    fn take_current(conn: &NodeConnection, push_id: u64) -> anyhow::Result<PendingPush> {
        let Some(pending) = conn.take_push() else {
            bail!(NO_PENDING);
        };
        if pending.id != push_id {
            conn.set_push(pending);
            bail!(REPLACED);
        }
        Ok(pending)
    }

    /// Check the files, then open (or resume) the node's staging session.
    ///
    /// Any push already pending is superseded *first*, before the local check
    /// and before the node is asked: a restage that is then refused, by either,
    /// leaves nothing pending rather than the push it was meant to replace.
    ///
    /// The checks send nothing: a manifest that does not decode, or an image
    /// that is not the one it signs, is refused here, so the wrong bytes never
    /// reach the node. The node checks the signature, board and security
    /// version at `Begin`, before erasing anything; a refusal comes back as an
    /// error carrying its reason. On success the push is held on `conn` for
    /// [`step`] to continue, under the id returned in the summary.
    pub async fn stage(
        conn: &NodeConnection,
        manifest: Vec<u8>,
        image: Vec<u8>,
    ) -> anyhow::Result<StageSummary> {
        let _alone = conn.exclusive_firmware().await;
        drop(conn.take_push());
        begin(conn, PushJob::new(&manifest, image)?).await
    }

    /// [`stage`] for a `.wffw` bundle: split it, run the same checks, and open
    /// the node's session. A file that is not a bundle, or whose image is not
    /// the one its manifest signed, is refused before anything is sent. A
    /// pending push is superseded first, as in [`stage`].
    pub async fn stage_bundle(
        conn: &NodeConnection,
        bundle: Vec<u8>,
    ) -> anyhow::Result<StageSummary> {
        let _alone = conn.exclusive_firmware().await;
        drop(conn.take_push());
        begin(conn, PushJob::from_bundle(bundle)?).await
    }

    /// Open (or resume) the node's session for a job already checked, and
    /// hold it on `conn` for [`step`]. The path both staging forms share; the
    /// caller holds the connection's firmware lock and has already cleared the
    /// pending push.
    async fn begin(conn: &NodeConnection, job: PushJob) -> anyhow::Result<StageSummary> {
        let resumed_from = conn
            .run(async |client| client.begin_firmware_update(job.wire().clone()).await)
            .await
            .map_err(|error| match error.downcast_ref::<ServerError>() {
                Some(refusal) => {
                    warn!(
                        node = %conn.label(),
                        reason = %refusal.message,
                        "node refused a firmware manifest"
                    );
                    anyhow::anyhow!("the node did not accept the manifest: {}", refusal.message)
                }
                None => error.context("the node could not be asked to begin the update"),
            })?;

        let image_len = job.image_len();
        if resumed_from > image_len {
            warn!(
                node = %conn.label(),
                resumed_from,
                image_len,
                "node reports more staged than the image holds"
            );
            bail!(
                "the node reports {resumed_from} bytes staged for an image of {image_len}; \
                 it is not staging this image"
            );
        }
        let build = &job.manifest().build;
        let summary = StageSummary {
            push_id: conn.next_push_id(),
            image_len,
            resumed_from,
            version: build.version.as_str().to_string(),
            commit: build.commit.as_str().to_string(),
            dirty: build.dirty,
            board: job.manifest().board.get(),
            security_version: job.manifest().security_version,
        };
        info!(
            node = %conn.label(),
            version = %summary.version,
            board = summary.board,
            security_version = summary.security_version,
            image_len,
            resumed_from,
            "staging a firmware update"
        );
        conn.set_push(PendingPush {
            id: summary.push_id,
            job,
            staged: resumed_from,
        });
        Ok(summary)
    }

    /// Explain a chunk that did not land, from inside the `run` that sent it.
    ///
    /// Done inside so the byte named is the one reached *within* the step, and
    /// so `run` still sees the underlying error (context does not hide it from
    /// a downcast) and keeps the connection when the node merely answered.
    fn chunk_failure(
        conn: &NodeConnection,
        error: anyhow::Error,
        offset: u32,
        image_len: u32,
    ) -> anyhow::Error {
        if let Some(refusal) = error.downcast_ref::<ServerError>() {
            warn!(
                node = %conn.label(),
                offset,
                reason = %refusal.message,
                "node refused a firmware chunk"
            );
            return error.context(format!("the node refused the chunk at byte {offset}"));
        }
        if error.downcast_ref::<OutOfStep>().is_some() {
            warn!(node = %conn.label(), offset, "node is out of step with the firmware push");
            return error.context(format!("the chunk at byte {offset} was answered wrongly"));
        }
        error.context(format!(
            "lost the node at byte {offset} of {image_len}; choose the same files again \
             to resume from what it has staged"
        ))
    }

    /// Send up to [`STEP_CHUNKS`] more chunks of the push `push_id` names and
    /// report how far the node is.
    ///
    /// Bounded so the connection's client lock goes back to the dashboard's
    /// poll between steps. On *any* error the pending push is cleared, so the
    /// browser's retry stages again and `Begin` resynchronises with what the
    /// node holds — except a stale `push_id`, which is refused without
    /// touching the push that replaced it.
    pub async fn step(conn: &NodeConnection, push_id: u64) -> anyhow::Result<PushProgress> {
        let _alone = conn.exclusive_firmware().await;
        let mut pending = take_current(conn, push_id)?;
        let image_len = pending.job.image_len();
        let from = pending.staged;

        let staged = conn
            .run(async |client| {
                let mut staged = from;
                for _ in 0..STEP_CHUNKS {
                    if staged >= image_len {
                        break;
                    }
                    staged = pending
                        .job
                        .write_next(client, staged)
                        .await
                        .map_err(|e| chunk_failure(conn, e, staged, image_len))?;
                }
                Ok(staged)
            })
            .await
            .map_err(|error| {
                if error.downcast_ref::<NotConnected>().is_some() {
                    error.context(
                        "could not reach the node, so nothing was sent; choose the same files \
                         again to resume from what it has staged",
                    )
                } else {
                    error
                }
            })?;

        pending.staged = staged;
        conn.set_push(pending);
        Ok(PushProgress { staged, image_len })
    }

    /// Ask the node to verify the staged image and arm it, ending the push.
    ///
    /// Three kinds of failure, and they are not alike:
    ///
    /// * the node *refused*: an error carrying its reason, and nothing armed;
    /// * the connection could not be *made*: an error saying `Finish` was never
    ///   sent and nothing was armed, so trying again is safe;
    /// * the connection was lost *after* `Finish` went out: not an error but
    ///   [`FinishOutcome::MaybeArmed`], because the node may have armed and
    ///   reset before its reply reached us, and guessing either way is wrong.
    pub async fn finish(conn: &NodeConnection, push_id: u64) -> anyhow::Result<FinishOutcome> {
        let _alone = conn.exclusive_firmware().await;
        let pending = take_current(conn, push_id)?;
        let image_len = pending.job.image_len();
        if pending.staged < image_len {
            bail!(
                "the image is not fully staged ({} of {image_len} bytes); choose the same files \
                 again to resume",
                pending.staged
            );
        }
        let version = pending.job.manifest().build.version.as_str().to_string();

        match conn
            .run(async |client| client.finish_firmware_update().await)
            .await
        {
            Ok(()) => {
                info!(node = %conn.label(), %version, "firmware image armed");
                Ok(FinishOutcome::Armed)
            }
            Err(error) => {
                if let Some(refusal) = error.downcast_ref::<ServerError>() {
                    warn!(
                        node = %conn.label(),
                        reason = %refusal.message,
                        "node refused to arm a firmware image"
                    );
                    return Err(anyhow::anyhow!(
                        "the node did not arm the image: {}",
                        refusal.message
                    ));
                }
                if error.downcast_ref::<NotConnected>().is_some() {
                    return Err(error.context(
                        "could not reach the node to ask it to verify the image; Finish was \
                         never sent, so nothing was armed. Try again",
                    ));
                }
                warn!(
                    node = %conn.label(),
                    %version,
                    error = %format!("{error:#}"),
                    "lost the node after sending Finish; it may have armed the image"
                );
                Ok(FinishOutcome::MaybeArmed {
                    reason: format!("{error:#}"),
                })
            }
        }
    }

    /// Read what the node runs, or that it cannot be updated this way.
    ///
    /// A host's refusal is a state, not a failure: it maps to
    /// [`FirmwareStatusView::Unsupported`], and [`NodeConnection::run`] keeps
    /// the client for it, so opening the tab on a host does not make the poll
    /// reconnect and warn that the node cannot be reached. Any other refusal is
    /// an error, and keeps the client too.
    pub async fn status(conn: &NodeConnection) -> anyhow::Result<FirmwareStatusView> {
        match conn
            .run(async |client| client.firmware_status().await)
            .await
        {
            Ok(status) => Ok(FirmwareStatusView::Status(status)),
            Err(error) => match error.downcast_ref::<ServerError>() {
                Some(refusal) if refusal.message == FIRMWARE_UNSUPPORTED => {
                    Ok(FirmwareStatusView::Unsupported)
                }
                Some(refusal) => Err(anyhow::anyhow!("{}", refusal.message)),
                None => Err(error),
            },
        }
    }
}
