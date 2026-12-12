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
//! * [`stage`] checks the image against its manifest and sends `Begin`;
//! * [`step`] sends at most [`STEP_CHUNKS`] chunks and hands the lock back;
//! * [`finish`] sends `Finish`.
//!
//! Between steps the poll gets its turn. The push in progress lives on the
//! [`NodeConnection`](crate::conn::NodeConnection), so it is scoped to the
//! credential that uploaded it.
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
/// Eight 2 KiB chunks is 16 KiB: over a serial link that is a few seconds at
/// worst, which is how long the dashboard's poll may be made to wait, and over
/// TLS it is imperceptible.
pub const STEP_CHUNKS: usize = 8;

/// What [`stage`] learned: the image about to be sent, as its manifest signs
/// it, and where the node says to start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSummary {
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
pub use ssr::status;
#[cfg(feature = "ssr")]
pub use ssr::step;

#[cfg(feature = "ssr")]
mod ssr {
    use anyhow::Context;
    use anyhow::bail;
    use wayfinder_client::ServerError;
    use wayfinder_client::firmware::PushJob;
    use wayfinder_protos::service::FIRMWARE_UNSUPPORTED;

    use super::FirmwareStatusView;
    use super::PushProgress;
    use super::STEP_CHUNKS;
    use super::StageSummary;
    use crate::conn::NodeConnection;
    use crate::conn::PendingPush;

    /// What to tell somebody whose push is no longer pending.
    const NO_PENDING: &str = "no update is in progress here; choose the manifest and image again";

    /// Separate a node's *answer* from a failure to get one.
    ///
    /// A refusal is a well-formed reply: the connection is sound and must stay
    /// up. Returned from inside a `run` closure as `Ok(Err(..))` it does, where
    /// a bare `Err` would drop the client and log "cannot reach the node's
    /// management API" for a node that is perfectly reachable.
    fn answered<T>(result: anyhow::Result<T>) -> anyhow::Result<Result<T, ServerError>> {
        match result {
            Ok(value) => Ok(Ok(value)),
            Err(error) => match error.downcast::<ServerError>() {
                Ok(refusal) => Ok(Err(refusal)),
                Err(error) => Err(error),
            },
        }
    }

    /// Check the files, then open (or resume) the node's staging session.
    ///
    /// The checks come first and send nothing: a manifest that does not decode,
    /// or an image that is not the one it signs, is refused here, so the wrong
    /// bytes never reach the node. Any push already pending is superseded.
    ///
    /// The node checks the signature, board and security version at `Begin`,
    /// before erasing anything; a refusal comes back as an error carrying its
    /// reason. On success the push is held on `conn` for [`step`] to continue.
    pub async fn stage(
        conn: &NodeConnection,
        manifest: Vec<u8>,
        image: Vec<u8>,
    ) -> anyhow::Result<StageSummary> {
        let job = PushJob::new(&manifest, image)?;
        // Superseded even if the node then refuses: a half-matching push must
        // not linger behind a failed restage.
        drop(conn.take_push());

        let begun = conn
            .run(async |client| answered(client.begin_firmware_update(job.wire().clone()).await))
            .await
            .context("the node could not be asked to begin the update")?;
        let resumed_from = begun
            .map_err(|e| anyhow::anyhow!("the node did not accept the manifest: {}", e.message))?;

        let image_len = job.image_len();
        if resumed_from > image_len {
            bail!(
                "the node reports {resumed_from} bytes staged for an image of {image_len}; \
                 it is not staging this image"
            );
        }
        let build = &job.manifest().build;
        let summary = StageSummary {
            image_len,
            resumed_from,
            version: build.version.as_str().to_string(),
            commit: build.commit.as_str().to_string(),
            dirty: build.dirty,
            board: job.manifest().board.get(),
            security_version: job.manifest().security_version,
        };
        conn.set_push(PendingPush {
            job,
            staged: resumed_from,
        });
        Ok(summary)
    }

    /// Send up to [`STEP_CHUNKS`] more chunks and report how far the node is.
    ///
    /// Bounded so the connection's lock goes back to the dashboard's poll
    /// between steps. On *any* error the pending push is cleared, so the
    /// browser's retry stages again and `Begin` resynchronises with what the
    /// node holds.
    pub async fn step(conn: &NodeConnection) -> anyhow::Result<PushProgress> {
        let Some(mut pending) = conn.take_push() else {
            bail!(NO_PENDING);
        };
        let image_len = pending.job.image_len();
        let from = pending.staged;

        let reached = conn
            .run(async |client| {
                let mut staged = from;
                for _ in 0..STEP_CHUNKS {
                    if staged >= image_len {
                        break;
                    }
                    match answered(pending.job.write_next(client, staged).await)? {
                        Ok(now) => staged = now,
                        Err(refusal) => return Ok(Err((staged, refusal))),
                    }
                }
                Ok(Ok(staged))
            })
            .await
            .with_context(|| {
                format!(
                    "lost the node at byte {from} of {image_len}; choose the same files again \
                     to resume from what it has staged"
                )
            })?;
        let staged = match reached {
            Ok(staged) => staged,
            Err((offset, refusal)) => bail!(
                "the node refused the chunk at byte {offset}: {}",
                refusal.message
            ),
        };

        pending.staged = staged;
        conn.set_push(pending);
        Ok(PushProgress { staged, image_len })
    }

    /// Ask the node to verify the staged image and arm it, ending the push.
    ///
    /// A refusal is the node's own reason. A transport error is the one
    /// ambiguous failure: the node may have armed and reset before its reply
    /// reached us, so the message says to check its status once it is back
    /// rather than guessing either way.
    pub async fn finish(conn: &NodeConnection) -> anyhow::Result<()> {
        let Some(pending) = conn.take_push() else {
            bail!(NO_PENDING);
        };
        let image_len = pending.job.image_len();
        if pending.staged < image_len {
            bail!(
                "the image is not fully staged ({} of {image_len} bytes); choose the same files \
                 again to resume",
                pending.staged
            );
        }

        let outcome = conn
            .run(async |client| answered(client.finish_firmware_update().await))
            .await
            .context(
                "lost the connection while the node was verifying the image. It may have armed \
                 it and reset; once it is back, the Running firmware panel says which build it \
                 runs",
            )?;
        outcome.map_err(|refusal| {
            anyhow::anyhow!("the node did not arm the image: {}", refusal.message)
        })
    }

    /// Read what the node runs, or that it cannot be updated this way.
    ///
    /// A host's refusal is mapped *inside* the closure and returned as a
    /// success: a bare `Err` would make `run` drop the client and warn that the
    /// node's management API cannot be reached, every time somebody opened the
    /// tab on a host.
    pub async fn status(conn: &NodeConnection) -> anyhow::Result<FirmwareStatusView> {
        let reply = conn
            .run(async |client| {
                Ok(match answered(client.firmware_status().await)? {
                    Ok(status) => Ok(FirmwareStatusView::Status(status)),
                    Err(refusal) if refusal.message == FIRMWARE_UNSUPPORTED => {
                        Ok(FirmwareStatusView::Unsupported)
                    }
                    Err(refusal) => Err(refusal),
                })
            })
            .await?;
        reply.map_err(|refusal| anyhow::anyhow!("{}", refusal.message))
    }
}
