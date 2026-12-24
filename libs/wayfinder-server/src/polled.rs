//! [`PolledServer`]: the TLS management listener for a router with no event
//! loop behind it.
//!
//! `wayfinder-driver` answers management requests from its own `select!` loop.
//! A caller that drives a router by hand (`wayfinder-tick-driver`, and through
//! it the live simulator) has no such loop and no tokio runtime: it owns the
//! router on one thread and calls into it when it chooses to. This runs the
//! same listener, handshake and access decisions on a background runtime, and
//! leaves each request for that thread to answer when it next calls
//! [`serve`](PolledServer::serve). The router is never shared.
//!
//! The descriptor is what lets such a caller sleep: it is readable exactly
//! while something is waiting, so it goes into the same `poll` as the caller's
//! other work.

use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use anyhow::Context;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use wayfinder::CentralRouter;
use wayfinder_protos::service::RenewalProviderData;
use wayfinder_protos::service::handle_router;
use wayfinder_protos::service::handle_unowned;
use wayfinder_protos::wayfinder::v1alpha::WayfinderRequest;
use wayfinder_protos::wayfinder::v1alpha::WayfinderResponse;

use crate::AuthSnapshot;
use crate::RouterAdapter;

/// Requests the connection tasks may have waiting for the router's owner
/// before the next one blocks its own connection.
const QUEUE: usize = 16;

/// How long dropping the server waits for its listener to close.
const SHUTDOWN: Duration = Duration::from_secs(1);

/// Something only the router's owner can answer. Dropping it unanswered closes
/// the connection it came from.
enum Job {
    /// An authorized management request.
    Request(WayfinderRequest, oneshot::Sender<WayfinderResponse>),
    /// What a connection is to be authorized against.
    Snapshot(oneshot::Sender<AuthSnapshot>),
}

/// One node's management API, served on TCP and answered by whoever owns the
/// node's router. See the module docs.
///
/// Create and drop it outside any async runtime: it owns one, and waits for it
/// to end.
pub struct PolledServer {
    /// `Some` until dropped.
    runtime: Option<Runtime>,
    addr: SocketAddr,
    jobs: mpsc::UnboundedReceiver<Job>,
    /// Holds at least one byte whenever `jobs` holds a job.
    wake: UnixStream,
    /// The node's identity, which `SetAuth` may replace.
    identity_seed: Option<[u8; 32]>,
    /// The provider named by the last `SetAuth`. Recorded because an install
    /// reports it back; nothing here renews against it.
    renewal_provider: Option<RenewalProviderData>,
}

impl PolledServer {
    /// Listen on `addr` (port 0 picks a free one) as the node whose identity
    /// is `identity_seed`.
    ///
    /// The holder of that seed may make any request, as on every node. The
    /// other tiers need a certificate, whose dates are judged by this
    /// machine's clock and not by the epoch [`serve`](Self::serve) is given.
    pub fn bind(addr: SocketAddr, identity_seed: [u8; 32]) -> anyhow::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("wayfinder-mgmt")
            .enable_all()
            .build()
            .context("starting the management runtime")?;
        let listener = runtime
            .block_on(crate::bind_tcp_server(addr))
            .with_context(|| format!("binding the management API to {addr}"))?;
        let addr = listener.local_addr()?;

        let (wake, waker) = UnixStream::pair()?;
        wake.set_nonblocking(true)?;
        waker.set_nonblocking(true)?;
        // Unbounded, but a connection has at most one job waiting, and the
        // listener bounds the connections.
        let (job_tx, jobs) = mpsc::unbounded_channel();
        let (query_tx, query_rx) = mpsc::channel(QUEUE);
        let (snapshot_tx, snapshot_rx) = mpsc::channel(QUEUE);
        runtime.spawn(hand_over(query_rx, snapshot_rx, job_tx, waker));
        runtime.spawn(async move {
            if let Err(error) =
                crate::serve_tls_server(listener, identity_seed, snapshot_tx, query_tx).await
            {
                tracing::error!(?error, "the management listener stopped");
            }
        });

        Ok(Self {
            runtime: Some(runtime),
            addr,
            jobs,
            wake,
            identity_seed: Some(identity_seed),
            renewal_provider: None,
        })
    }

    /// The address it listens on, with the port the system picked.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Answer everything that is waiting from `router`, as of `now` on the
    /// caller's monotonic clock, and return how many answers that was. Never
    /// blocks.
    ///
    /// `epoch_unix` is the unix second `now == 0` stands for, which a
    /// certificate being installed is judged by. `None` is a node with no
    /// clock, which judges no dates.
    pub fn serve<
        const ORIGINATORS: usize,
        const INTERFACES: usize,
        const MCAST_MEMBERS: usize,
        const LOCAL_MCAST: usize,
        const IDENT_TABLE: usize,
        const IDENT_LIVE: usize,
        const LINK_QUALITY: usize,
        const NEIGHBOR_KEYS: usize,
        const REVOKED: usize,
        const IN_FLIGHT_CERT_REQUESTS: usize,
        const PENDING_REPLIES: usize,
        const TRACKED_DESTS: usize,
        const REPORTING_SOURCES: usize,
    >(
        &mut self,
        router: &mut CentralRouter<
            ORIGINATORS,
            INTERFACES,
            MCAST_MEMBERS,
            LOCAL_MCAST,
            IDENT_TABLE,
            IDENT_LIVE,
            LINK_QUALITY,
            NEIGHBOR_KEYS,
            REVOKED,
            IN_FLIGHT_CERT_REQUESTS,
            PENDING_REPLIES,
            TRACKED_DESTS,
            REPORTING_SOURCES,
        >,
        now: Duration,
        epoch_unix: Option<u64>,
    ) -> usize {
        self.clear_wake();
        let mut served = 0;
        while let Ok(job) = self.jobs.try_recv() {
            served += 1;
            // A failed send is a client that has already gone.
            match job {
                Job::Snapshot(reply) => {
                    let _ = reply.send(AuthSnapshot::capture(&*router, self.identity_seed));
                }
                Job::Request(request, reply) => {
                    let mut adapter = RouterAdapter::new(router, now)
                        .with_epoch_unix(Duration::from_secs(epoch_unix.unwrap_or(0)))
                        .with_clock_trusted(epoch_unix.is_some())
                        .with_identity(&mut self.identity_seed)
                        .with_renewal_provider(&mut self.renewal_provider);
                    let response =
                        handle_router(&mut adapter, request).unwrap_or_else(handle_unowned);
                    let _ = reply.send(response);
                }
            }
        }
        served
    }

    /// Close every connection that is waiting for an answer, and return how
    /// many were: a node that is powered off. Never blocks.
    pub fn refuse(&mut self) -> usize {
        self.clear_wake();
        std::iter::from_fn(|| self.jobs.try_recv().ok()).count()
    }

    /// Empty the wake-up socket. Always before the queue: a job added in
    /// between then leaves a byte behind, at worst one spurious wake.
    fn clear_wake(&mut self) {
        let mut scratch = [0u8; 64];
        loop {
            match self.wake.read(&mut scratch) {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }
}

/// Readable while a request is waiting for [`serve`](PolledServer::serve) or
/// [`refuse`](PolledServer::refuse).
impl AsFd for PolledServer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.wake.as_fd()
    }
}

impl Drop for PolledServer {
    fn drop(&mut self) {
        // Waits, so that the port is free again by the time this returns.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(SHUTDOWN);
        }
    }
}

/// Move the connections' requests onto the owner's queue, waking it for each.
async fn hand_over(
    mut queries: crate::QueryRx,
    mut snapshots: crate::AuthSnapshotRx,
    jobs: mpsc::UnboundedSender<Job>,
    mut waker: UnixStream,
) {
    loop {
        let job = tokio::select! {
            Some((request, reply)) = queries.recv() => Job::Request(request, reply),
            Some(reply) = snapshots.recv() => Job::Snapshot(reply),
            else => return,
        };
        if jobs.send(job).is_err() {
            return;
        }
        // A full socket is already readable, which is all a wake-up is.
        let _ = waker.write(&[0]);
    }
}
