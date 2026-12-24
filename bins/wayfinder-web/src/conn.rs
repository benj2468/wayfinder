//! The dashboard's connection to a node's management API.
//!
//! Server-side only, and the only place in this crate that speaks the
//! management protocol. Lives in the axum state and is reached from `#[server]`
//! functions; the browser never touches it.
//!
//! # Why a single client behind a mutex
//!
//! [`Client`] owns one stream and takes `&mut self` per request, so it cannot be
//! shared. Rather than a pool, this holds one connection and serialises polls
//! through it — a dashboard polls roughly once a second, and one lock per poll
//! costs nothing. Several concurrent viewers would queue behind each other; if
//! that ever matters, a pool goes here and no caller changes.
//!
//! The reconnect policy is the TUI's (`wayfinder-tui`'s `refresh`): connect
//! lazily, and on any failure drop the client so the next poll reconnects. A
//! node restarting, or a cable moving, then costs one failed poll rather than a
//! dashboard that is wedged until someone restarts it.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use tokio::sync::Mutex;
use tokio::sync::MutexGuard;
use tracing::debug;
use tracing::info;
use tracing::trace;
use tracing::warn;
use wayfinder_client::Client;
use wayfinder_client::ServerError;
use wayfinder_client::firmware::OutOfStep;
use wayfinder_client::firmware::PushJob;

/// How the dashboard reaches the node: the authenticated TLS management API of
/// a host node, or the unauthenticated serial port an embedded node exposes for
/// debugging.
///
/// The same type the TUI and `wayfinderctl` connect over, re-exported under the
/// name this crate uses it by. Kept shared rather than restated so a change to
/// how a client reaches a node — a new transport, a different reconnect
/// behaviour — reaches all three dashboards at once.
pub use wayfinder_client::ConnectTarget as Target;

/// Why a [`NodeConnection::run`] never reached the node: the connection could
/// not be established, so *nothing was sent*.
///
/// A distinct type so a caller can downcast to it. The difference matters to a
/// request that cannot be repeated blindly: a firmware `Finish` that failed to
/// connect was never sent and armed nothing, while one that failed after the
/// request went out may have been acted on. It renders as the connect error
/// it wraps, so the text an operator reads is unchanged.
#[derive(Debug)]
pub struct NotConnected(anyhow::Error);

impl std::fmt::Display for NotConnected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for NotConnected {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // The wrapped error's own causes, so `{:#}` prints the same chain it
        // would have without the wrapper.
        std::error::Error::source(&*self.0)
    }
}

/// Whether `error` is a failure of the *request* on a stream that is still
/// sound, so the connection must be kept.
///
/// The node answering "no" ([`ServerError`]) and the node answering something
/// other than what a chunk's arithmetic expects ([`OutOfStep`]) are both whole
/// replies read off a healthy stream. Dropping the client for either would
/// reconnect to the same node for nothing, and log "cannot reach" about one
/// that is plainly reachable.
fn stream_is_sound(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ServerError>().is_some() || error.downcast_ref::<OutOfStep>().is_some()
}

/// What has already been said about the connection's health.
///
/// The dashboard polls roughly once a second, so an unreachable node produces a
/// failure per second. Logging each one would bury the first — the only one that
/// carries new information — under sixty copies a minute, and a node left down
/// overnight would fill the log with a single repeated line. So a failure is
/// reported when it *changes*: the first one, a different one, and the recovery
/// that ends it.
///
/// Suppression is by error text rather than a timer on purpose. A repeat is
/// silent for as long as nothing changes, however long that is, and the moment
/// the cause changes — refused, then denied, then a timeout — the operator sees
/// it, which is exactly when the log is worth reading.
#[derive(Default)]
struct Health {
    /// The failure already reported, or `None` while the node is reachable.
    reported: Option<String>,
}

impl Health {
    /// Record a failed attempt, returning whether it is news: `true` for the
    /// first failure and for one whose cause differs from the last reported.
    fn failed(&mut self, error: &str) -> bool {
        if self.reported.as_deref() == Some(error) {
            return false;
        }
        self.reported = Some(error.to_string());
        true
    }

    /// Record a successful attempt, returning whether it is a *recovery* — a
    /// success that ends a reported failure, and so closes the story that
    /// failure opened. Steady success on a healthy node returns `false`.
    fn succeeded(&mut self) -> bool {
        self.reported.take().is_some()
    }
}

/// The mutable half of a [`NodeConnection`], behind one lock.
///
/// The health tracker shares the client's lock rather than taking its own: they
/// are updated together on every poll, so a second lock could only let the two
/// disagree about whether the node is up.
#[derive(Default)]
struct State {
    /// The live client, or `None` before the first poll and after a failure.
    client: Option<Client>,
    /// What has already been reported about this connection.
    health: Health,
}

/// A firmware push the browser has begun and is driving a step at a time.
///
/// Held on the connection rather than in the browser: the image is up to megabytes
/// and the browser only ever asks for "the next step", so the bytes stay where
/// the chunks are cut from. See [`crate::firmware`] for why a push is driven in
/// bounded steps at all.
pub(crate) struct PendingPush {
    /// Names this push among the ones the connection has held, so a step or
    /// finish can tell that the push it was started for has been replaced.
    pub(crate) id: u64,
    /// The checked manifest and image being sent.
    pub(crate) job: PushJob,
    /// Bytes of the image the node reports staged: where the next step starts.
    pub(crate) staged: u32,
}

/// A lazily-established, automatically-reconnecting connection to one node.
pub struct NodeConnection {
    /// What to connect to, and how.
    target: Target,
    /// The client and what has been said about it.
    state: Mutex<State>,
    /// The push in progress, if any.
    ///
    /// On the connection because a connection is already scoped to the
    /// credential that uploaded the image: per session in login mode, per
    /// process in static mode. A plain `std` mutex, held only to move the value
    /// in or out and never across an `.await`, so it cannot queue behind the
    /// client's lock and starve the dashboard's poll.
    pending_push: std::sync::Mutex<Option<PendingPush>>,
    /// Held across a whole firmware operation (stage, step or finish), so two
    /// of them on one connection run one at a time.
    ///
    /// Separate from `state` because a step must hand the client's lock back
    /// to the poll between steps, while the *push's* consistency spans the
    /// take-the-push, send and put-it-back inside one: without this, a `stage`
    /// for another image could send `Begin` in that gap and the step's chunk
    /// would land in the new image's session. Taken before `state` and never
    /// the other way round, and the poll never takes it, so it cannot starve
    /// the poll.
    firmware_op: Mutex<()>,
    /// The last push id handed out; ids start at 1.
    last_push_id: AtomicU64,
}

impl NodeConnection {
    /// Build a connection to `target`. Does no I/O — the first [`run`] call
    /// establishes the connection, so the server starts even with the node
    /// down and recovers on its own when the node comes back.
    ///
    /// [`run`]: NodeConnection::run
    pub fn new(target: Target) -> Self {
        Self {
            target,
            state: Mutex::new(State::default()),
            pending_push: std::sync::Mutex::new(None),
            firmware_op: Mutex::new(()),
            last_push_id: AtomicU64::new(0),
        }
    }

    /// Wait for, and hold, the right to run one firmware operation on this
    /// connection; see the `firmware_op` field.
    pub(crate) async fn exclusive_firmware(&self) -> MutexGuard<'_, ()> {
        self.firmware_op.lock().await
    }

    /// A push id no earlier push on this connection has had.
    pub(crate) fn next_push_id(&self) -> u64 {
        self.last_push_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Record `push` as the one in progress, replacing any earlier one.
    pub(crate) fn set_push(&self, push: PendingPush) {
        *self
            .pending_push
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(push);
    }

    /// Take the push in progress, leaving none.
    ///
    /// Taking rather than borrowing is how an error clears it: a step that
    /// fails simply does not put the push back, and the browser's retry stages
    /// again, which resynchronises with what the node actually holds.
    pub(crate) fn take_push(&self) -> Option<PendingPush> {
        self.pending_push
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The connection's display label; see [`Target::label`].
    pub fn label(&self) -> String {
        self.target.label()
    }

    /// The network address this connection dials, when it dials one at all.
    ///
    /// Distinct from [`label`] because a label is for a human reading the
    /// header — it names *something* for every target — while this answers
    /// "could another device connect here?", and over a serial port nothing
    /// could. [`label`] returns `/dev/ttyACM0 @ 115200 baud` there, which is a
    /// fine header and a wrong answer to hand somebody enrolling a device.
    ///
    /// Says nothing about whether the address is *reachable* from anywhere
    /// else: a loopback dial answers with loopback.
    ///
    /// [`label`]: NodeConnection::label
    pub fn dialled_address(&self) -> Option<String> {
        match &self.target {
            Target::Tls(endpoint) => Some(endpoint.addr.to_string()),
            Target::Serial { .. } => None,
        }
    }

    /// Whether a connection is currently established.
    ///
    /// Intended for the status strip and for tests asserting the connection is
    /// reused across polls; correctness never depends on it, since [`run`]
    /// connects on demand anyway.
    ///
    /// [`run`]: NodeConnection::run
    pub fn is_connected(&self) -> bool {
        self.state
            .try_lock()
            .is_ok_and(|guard| guard.client.is_some())
    }

    /// Run one exchange against the node, connecting first if needed.
    ///
    /// `op` gets the connected client and may issue any number of requests; it
    /// is passed the whole client rather than one request at a time so a poll
    /// that reads ten tables takes one lock and one connection decision instead
    /// of ten.
    ///
    /// On failure — whether connecting or inside `op` — the client is dropped so
    /// the next call reconnects, and so it is when the caller abandons this
    /// future part-way. A half-consumed stream is unusable for framing
    /// reasons anyway: a response that arrived late would be read as the answer
    /// to the *next* request, which is worse than reconnecting.
    ///
    /// **The exception is the node answering.** An error that downcasts to
    /// [`ServerError`] (a refusal) or [`OutOfStep`] (a reply that disagrees
    /// with a chunk's arithmetic) was read whole off a sound stream: the client
    /// is kept, no failure is recorded or logged, and the error is still
    /// returned for the caller to report. A failure to *connect* is wrapped in
    /// [`NotConnected`], so a caller can tell "nothing was sent" from a
    /// request that went out and was never answered.
    ///
    /// Failures are also logged, gated by [`Health`] so a node that stays down
    /// is reported once rather than once per poll. The `stage` field separates
    /// the two ways a poll can fail, because they have different causes:
    /// `connect` is the address, TLS or authentication, while `request` is a
    /// node that accepted the connection and then failed to answer.
    pub async fn run<T, F>(&self, op: F) -> anyhow::Result<T>
    where
        F: AsyncFnOnce(&mut Client) -> anyhow::Result<T>,
    {
        let mut guard = self.state.lock().await;
        let node = self.target.label();

        // Taken out for the length of the exchange, and put back only once it
        // has read everything it asked for. A caller can also drop this future
        // at any `.await` (a browser that disconnects does), and then nothing
        // below runs, so the safe state has to be the one it is left in.
        //
        // `stage` rides along with the error so the report below can name which
        // half failed without inspecting the error's text.
        let connected = match guard.client.take() {
            Some(client) => Ok(client),
            None => {
                debug!(%node, "opening a management connection");
                self.target
                    .connect()
                    .await
                    .inspect(|_| debug!(%node, "management connection established"))
                    .map_err(|e| ("connect", anyhow::Error::new(NotConnected(e))))
            }
        };
        let outcome = match connected {
            Ok(mut client) => {
                let result = op(&mut client).await;
                if result.as_ref().err().is_none_or(stream_is_sound) {
                    guard.client = Some(client);
                }
                result.map_err(|e| ("request", e))
            }
            Err(e) => Err(e),
        };

        match outcome {
            Ok(value) => {
                if guard.health.succeeded() {
                    info!(%node, "node reachable again");
                }
                Ok(value)
            }
            Err((_, e)) if stream_is_sound(&e) => {
                // The node answered; see the doc comment above.
                if guard.health.succeeded() {
                    info!(%node, "node reachable again");
                }
                Err(e)
            }
            Err((stage, e)) => {
                // `{e:#}` renders the whole `anyhow` chain on one line — the
                // outer context ("TLS handshake with the management API") is
                // rarely the part that identifies the fault.
                let error = format!("{e:#}");
                if guard.health.failed(&error) {
                    warn!(%node, stage, %error, "cannot reach the node's management API");
                } else {
                    trace!(%node, stage, %error, "node still unreachable");
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first failure is worth an operator's attention; the identical
    /// failure on the next poll is not. A dashboard polls about once a second,
    /// so reporting every attempt would bury the one line that mattered under
    /// sixty copies a minute.
    #[test]
    fn a_repeated_failure_is_reported_once() {
        let mut health = Health::default();

        assert!(health.failed("connection refused"));
        assert!(!health.failed("connection refused"));
        assert!(!health.failed("connection refused"));
    }

    /// A *different* failure is a different fact about the node — the operator
    /// fixed one thing and hit the next — so it is reported even though the
    /// connection was already down.
    #[test]
    fn a_changed_failure_is_reported_again() {
        let mut health = Health::default();

        assert!(health.failed("connection refused"));
        assert!(health.failed("authentication denied"));
        assert!(!health.failed("authentication denied"));
    }

    /// Recovery is only worth saying if something was wrong: it closes the
    /// story the failure line opened. Steady polling of a healthy node says
    /// nothing at all.
    #[test]
    fn recovery_is_reported_only_after_a_failure() {
        let mut health = Health::default();

        assert!(!health.succeeded(), "a first success is unremarkable");

        assert!(health.failed("connection refused"));
        assert!(health.succeeded(), "back after a failure is worth saying");
        assert!(!health.succeeded());
    }

    /// Recovering clears the reported failure, so the *same* error returning
    /// later is a fresh event rather than a suppressed repeat. Without this a
    /// node flapping between up and down would go silent after its first cycle.
    #[test]
    fn a_failure_returning_after_recovery_is_reported() {
        let mut health = Health::default();

        assert!(health.failed("connection refused"));
        assert!(health.succeeded());
        assert!(health.failed("connection refused"));
    }
}
