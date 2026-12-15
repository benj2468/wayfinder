//! A management-API client bound to a physical board, or to a Linux node on
//! the rig's network (design 43 §4.6).
//!
//! Every test drives a node through [`wayfinder_client::Client`] and never
//! through a transport of its own. That is deliberate: the board's port is
//! unauthenticated today (#59), and when it stops being so, this is the
//! one place that changes.

use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;
use std::time::Instant;

use std::ops::Deref;
use std::ops::DerefMut;

use anyhow::Context;
use wayfinder_client::Client;
use wayfinder_client::Endpoint;

use crate::board::Board;
use crate::diagnostics::Diagnostics;
use crate::inventory::HostSpec;
use crate::recovery;
use crate::recovery::AfterReset;
use crate::recovery::CycleOutcome;
use crate::recovery::HostReset;
use crate::recovery::HostResetCase;
use crate::recovery::HostResetOutcome;
use crate::recovery::Recovery;
use crate::recovery::RigFault;

/// The baud rate a board's CDC-ACM port is opened at.
///
/// Nominal: CDC-ACM is a USB pipe and the line rate is not honoured by
/// anything, but `tokio_serial` requires one.
pub const DEFAULT_BAUD: u32 = 115_200;

/// How long [`Node::attach`] keeps retrying a board that has not finished
/// enumerating, at least.
///
/// For a board, a floor rather than a ceiling: the deadline is checked between
/// attempts, so one serial attempt in flight when it passes still runs to
/// completion. For a host ([`Node::attach_host`]) it is a ceiling: each TLS
/// attempt is itself cut off at the deadline, because a host that accepts the
/// connection and then says nothing would otherwise hang the run.
///
/// A board re-enumerates after a reset, and the device node reappears before it
/// is ready to answer. Retrying here rather than making every test sleep is
/// what keeps the tests free of the arbitrary waits that make a rig flaky.
pub const ATTACH_TIMEOUT: Duration = Duration::from_secs(20);

/// A live management connection to a board.
pub struct Node {
    client: Client,
    role: String,
    _live: LiveConnection,
}

/// One open management connection, board or host, counted for as long as it
/// lives. A USB host reset re-enumerates every device on the bus and drops
/// the Pi's Ethernet, so it would cut each of them from under the test: the
/// reset is withheld while any is open ([`HostReset::OthersOpen`]).
struct LiveConnection(());

/// How many [`LiveConnection`]s this process holds.
static LIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

impl LiveConnection {
    /// Count one more connection until this is dropped.
    fn open() -> LiveConnection {
        LIVE_CONNECTIONS.fetch_add(1, SeqCst);
        LiveConnection(())
    }

    /// How many are open.
    fn count() -> usize {
        LIVE_CONNECTIONS.load(SeqCst)
    }
}

impl Drop for LiveConnection {
    fn drop(&mut self) {
        LIVE_CONNECTIONS.fetch_sub(1, SeqCst);
    }
}

/// Where a USB host reset for a silent board left the attach
/// ([`Node::attach`]).
enum HostAttempt {
    /// The board answered after the reset, and its probe came back.
    Attached(Node),
    /// The rig failed ([`AfterReset::RigFault`]): returned as the attach's
    /// error without going on to a power-cycle.
    RigFault(anyhow::Error),
    /// No reset was taken, or the board stayed silent after it: the error to
    /// carry on to the power-cycle rules with.
    Silent(anyhow::Error),
}

impl Node {
    /// Open `board`'s management port, retrying until it answers or
    /// [`ATTACH_TIMEOUT`] elapses.
    ///
    /// Readiness is a successful `GetNodeInfo`, not a successful `open`: the
    /// device node appears while the far side is still bringing USB up, so an
    /// open that succeeds proves nothing about the node behind it.
    ///
    /// **On a nextest retry, a board that does not answer is power-cycled
    /// once** and attached again, if the inventory gives it a switched port
    /// (design 43 §4.7 step 5, [`crate::recovery`]). It prints a
    /// [`RECOVERED_PREFIX`](crate::recovery::RECOVERED_PREFIX) line once it
    /// knows whether the cycle happened and the board came back, which the
    /// run's report carries into its summary. On a first try,
    /// or for a board without a `power` table, not answering is the error.
    ///
    /// **Before that, on any try, a board gone from the USB bus has the rig
    /// reset its USB host once** ([`HostReset`]), where the rig offers it.
    /// That most likely repairs the host, not the board, so it needs no
    /// retry; it prints its own `RECOVERED:` line, and a pass after it is
    /// reported as recovered rather than clean. A board still silent after it,
    /// or one whose reset was withheld because the test holds another
    /// connection, goes on to the power-cycle above. A rig that fails the
    /// reset, or a reset that leaves the board's probe unenumerated, fails
    /// the attach as a rig fault without one. Every rig fault is marked
    /// [`RigFault`], so a caller can tell it from a silent board with
    /// [`recovery::is_rig_fault`] rather than by its message.
    ///
    /// After a host reset in this try, every probed board attached waits for
    /// its probe too, since the reset re-enumerated all of them.
    pub async fn attach(board: &Board) -> anyhow::Result<Node> {
        let silent = match Node::wait_for(board).await {
            Ok(node) => {
                if recovery::HOST_WAS_RESET.load(SeqCst) {
                    Node::probe_settles(board).await.with_context(|| {
                        RigFault(format!(
                            "board {:?} answered after this try's USB host reset, but its \
                             probe was not re-enumerated: a rig fault",
                            board.role()
                        ))
                    })?;
                }
                return Ok(node);
            }
            Err(e) => e,
        };
        let silent = match Node::reset_host(board, silent).await {
            HostAttempt::Attached(node) => return Ok(node),
            HostAttempt::RigFault(e) => return Err(e),
            HostAttempt::Silent(e) => e,
        };
        let power = board.spec().power.as_ref();
        match recovery::plan(
            recovery::current_attempt(),
            power,
            recovery::already_recovered(),
        ) {
            Recovery::FirstTry => Err(silent),
            Recovery::NoPower => Err(silent.context(format!(
                "board {:?} stopped answering on a retry and has no `power` table, so the rig \
                 could not recover it",
                board.role()
            ))),
            Recovery::AlreadyRecovered => Err(silent.context(format!(
                "board {:?} stopped answering on a retry that had already power-cycled a board \
                 once; recovery is once",
                board.role()
            ))),
            Recovery::PowerCycle => {
                recovery::mark_recovered();
                let (outcome, result) = match board.cycle_power() {
                    Err(e) => (
                        CycleOutcome::RigFault,
                        Err(e.context(RigFault(format!(
                            "board {:?} stopped answering on a retry, and the rig could not \
                             power-cycle it (before the attempt: {silent:#})",
                            board.role()
                        )))),
                    ),
                    Ok(()) => match Node::wait_for(board).await {
                        Ok(node) => (CycleOutcome::Answered, Ok(node)),
                        Err(e) => (
                            CycleOutcome::StillSilent,
                            Err(e.context(format!(
                                "board {:?} stopped answering on a retry, and power-cycling it \
                                 did not bring it back (before the cycle: {silent:#})",
                                board.role()
                            ))),
                        ),
                    },
                };
                // Printed only now, so the summary says what happened rather
                // than what was about to be tried.
                if let Some(power) = power {
                    eprintln!("{}", recovery::recovered_line(board.role(), power, outcome));
                }
                result
            }
        }
    }

    /// Have the rig reset its USB host for `board`, which did not answer with
    /// `silent`, if [`recovery::host_reset_plan`] says to, and attach again.
    ///
    /// Whatever it decides, what it learned goes into the error: a board gone
    /// from the bus with no reset to be had reads very differently from a
    /// firmware that stopped answering.
    async fn reset_host(board: &Board, silent: anyhow::Error) -> HostAttempt {
        let role = board.role();
        let wanted = &board.spec().usb;
        let offered = recovery::host_reset_dir();
        let presence = recovery::bus_presence(Path::new(crate::discover::USB_DEVICES_DIR), wanted);
        let gone =
            format!("board {role:?} vanished from the USB bus (no device with serial {wanted:?})");
        let dir = match recovery::host_reset_plan(HostResetCase {
            presence,
            dir: offered.as_deref(),
            open_connections: LiveConnection::count(),
        }) {
            HostReset::OnBus => return HostAttempt::Silent(silent),
            HostReset::Unsure => {
                return HostAttempt::Silent(silent.context(format!(
                    "could not tell whether board {role:?} is still on the USB bus, so the rig \
                     did not reset its USB host: a reset is never taken on a guess"
                )));
            }
            HostReset::Unavailable => {
                return HostAttempt::Silent(silent.context(format!(
                    "{gone}, and nothing here can reset the USB host (no {})",
                    recovery::HOST_RESET_DIR_ENV
                )));
            }
            HostReset::OthersOpen { open } => {
                let outcome = HostResetOutcome::Withheld { open };
                eprintln!("{}", recovery::host_reset_line(role, outcome));
                return HostAttempt::Silent(silent.context(format!(
                    "{gone}, and the rig did not reset its USB host because this test holds \
                     {open} other connection(s) open, which a reset would cut"
                )));
            }
            HostReset::Reset { dir } => dir.to_path_buf(),
        };
        if !recovery::take_once(&recovery::HOST_RESET_DONE) {
            return HostAttempt::Silent(silent.context(format!(
                "{gone} again, after this try had already reset the USB host once"
            )));
        }

        let requested = tokio::task::spawn_blocking(move || {
            recovery::request_host_reset(&dir, recovery::HOST_RESET_TIMEOUT)
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("the host-reset request task panicked: {e}")));
        let before = format!("(before the reset: {silent:#})");
        let (outcome, result) = match requested {
            Err(e) => (
                recovery::host_reset_outcome(false, false, false),
                Err(e.context(RigFault(format!("{gone} {before}")))),
            ),
            Ok(()) => {
                // Carried out: every device on the bus re-enumerated, whatever
                // this board does next.
                recovery::HOST_WAS_RESET.store(true, SeqCst);
                match Node::wait_for(board).await {
                    Err(e) => (
                        recovery::host_reset_outcome(true, false, false),
                        Err(e.context(format!(
                            "{gone}, and did not come back after the rig reset its USB host \
                             {before}"
                        ))),
                    ),
                    // Answering is not the whole board back: the reset
                    // re-enumerated its probe too, which can trail the
                    // management port by seconds, and a test's next step is
                    // often a reset through it.
                    Ok(node) => match Node::probe_settles(board).await {
                        Ok(()) => (recovery::host_reset_outcome(true, true, true), Ok(node)),
                        Err(e) => (
                            recovery::host_reset_outcome(true, true, false),
                            Err(e.context(RigFault(format!(
                                "{gone}; the rig reset its USB host and the board answered \
                                 again, but its probe was not re-enumerated: a rig fault \
                                 {before}"
                            )))),
                        ),
                    },
                }
            }
        };
        // Printed only now, as a power-cycle's line is.
        eprintln!("{}", recovery::host_reset_line(role, outcome));
        match result {
            Ok(node) => HostAttempt::Attached(node),
            Err(e) if outcome.after() == AfterReset::CarryOn => HostAttempt::Silent(e),
            Err(e) => HostAttempt::RigFault(e),
        }
    }

    /// Wait for `board`'s probe, if it has one, to be enumerated again, for at
    /// most [`recovery::HOST_RESET_SETTLE`]. A board without a probe has
    /// nothing to wait for. The error carries the last lookup's failure.
    async fn probe_settles(board: &Board) -> anyhow::Result<()> {
        if board.spec().probe.is_none() {
            return Ok(());
        }
        let board = board.clone();
        tokio::task::spawn_blocking(move || {
            let mut last = None;
            let back = recovery::wait_until(
                recovery::HOST_RESET_SETTLE,
                Duration::from_millis(500),
                || match board.probe() {
                    Ok(_) => true,
                    Err(e) => {
                        last = Some(e);
                        false
                    }
                },
            );
            let late = format!("probe not back within {:?}", recovery::HOST_RESET_SETTLE);
            match last {
                _ if back => Ok(()),
                Some(e) => Err(e.context(late)),
                None => Err(anyhow::anyhow!(late)),
            }
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("the probe wait task panicked: {e}")))
    }

    /// Wait for `board`'s management port to answer, retrying until it does
    /// or [`ATTACH_TIMEOUT`] elapses. [`attach`](Self::attach) without the
    /// recovery, which is what [`Board::power_cycle`] waits with: recovering
    /// a board by power-cycling it must not recurse into another recovery.
    pub(crate) async fn wait_for(board: &Board) -> anyhow::Result<Node> {
        let deadline = Instant::now() + ATTACH_TIMEOUT;
        let mut last: Option<anyhow::Error> = None;

        while Instant::now() < deadline {
            match Node::try_attach(board).await {
                Ok(node) => return Ok(node),
                Err(e) => last = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        Err(match last {
            Some(e) => e.context(format!(
                "board {:?} did not answer its management port within {:?}",
                board.role(),
                ATTACH_TIMEOUT
            )),
            None => anyhow::anyhow!("board {:?}: attach deadline already passed", board.role()),
        })
    }

    /// One attach attempt: resolve the port, open it, and prove the node
    /// answers.
    async fn try_attach(board: &Board) -> anyhow::Result<Node> {
        let port = board.management_port()?;
        let path = port
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("management port path is not UTF-8: {port:?}"))?;
        let mut client = Client::connect_serial(path, DEFAULT_BAUD).await?;
        client.node_info().await?;
        Ok(Node::new(client, board.role()))
    }

    /// Connect to `host`'s TLS management API and authenticate as the rig,
    /// retrying until it answers or [`ATTACH_TIMEOUT`] elapses.
    ///
    /// Readiness is the same as for a board — a successful `GetNodeInfo`, not
    /// a successful connect — and the retry is the same: a `wayfinder-tap`
    /// just restarted refuses connections until its listener is bound.
    ///
    /// The credential is read **once, before** the loop. A seed file the rig
    /// does not have is a misconfiguration, not a node still coming up, and
    /// retrying it would only turn the error into a timeout.
    pub async fn attach_host(host: &HostSpec) -> anyhow::Result<Node> {
        Node::attach_host_within(host, ATTACH_TIMEOUT).await
    }

    /// [`attach_host`](Self::attach_host) with the deadline as a parameter, so
    /// a test of the deadline does not take [`ATTACH_TIMEOUT`] to run.
    async fn attach_host_within(host: &HostSpec, budget: Duration) -> anyhow::Result<Node> {
        let endpoint = host_endpoint(host)
            .with_context(|| format!("host {:?}: loading the rig's credential", host.role))?;
        let deadline = Instant::now() + budget;
        let mut last: Option<anyhow::Error> = None;

        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            // Bound the attempt itself, not only the gap between attempts:
            // `connect_tls` puts no timeout on the TCP connect, the handshake
            // or the `Authenticate` reply, so a host that accepts and then
            // says nothing would otherwise hold this loop forever.
            match tokio::time::timeout(left, Node::try_attach_host(&endpoint, &host.role)).await {
                Ok(Ok(node)) => return Ok(node),
                Ok(Err(e)) => last = Some(e),
                Err(_) => {
                    last = Some(anyhow::anyhow!(
                        "no answer to the attempt within the {left:?} left"
                    ))
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        Err(match last {
            Some(e) => e.context(format!(
                "host {:?} did not answer its management API at {} within {:?}",
                host.role, host.address, budget
            )),
            None => anyhow::anyhow!("host {:?}: attach deadline already passed", host.role),
        })
    }

    /// One TLS attach attempt: connect, authenticate, and prove the node
    /// answers.
    async fn try_attach_host(endpoint: &Endpoint, role: &str) -> anyhow::Result<Node> {
        let mut client =
            Client::connect_tls(&endpoint.addr, &endpoint.node_key, &endpoint.identity).await?;
        client.node_info().await?;
        Ok(Node::new(client, role))
    }

    /// A connection to `role` over `client`, counted as a [`LiveConnection`]
    /// until it is dropped.
    fn new(client: Client, role: &str) -> Node {
        Node {
            client,
            role: role.to_string(),
            _live: LiveConnection::open(),
        }
    }

    /// The role of the board behind this connection.
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Print what this board says about itself, to stderr.
    ///
    /// For a test whose value is the *record* rather than an assertion — a
    /// smoke run, or a soak whose interesting output is what the board reports
    /// afterwards. [`with_diagnostics`](Self::with_diagnostics) is the
    /// assertion-shaped counterpart.
    pub async fn report(&mut self) {
        eprintln!("{}", Diagnostics::collect(self).await);
    }

    /// Run `body`, and on failure attach a [`Diagnostics`] dump to the error.
    ///
    /// Lives here rather than in each test because the test that most needs a
    /// dump is the one that failed in a way its author did not anticipate
    /// (design 21 §4.5) — so remembering to ask for one is exactly the wrong
    /// thing to leave to the caller. A bare assertion failure against a board
    /// is nearly useless: the interesting state is on the part, and the part
    /// may have reset.
    ///
    /// Wrap the assertions, not the setup. A failure during setup should say
    /// what could not be arranged; only once the board is in the state under
    /// test does its own account of itself become the interesting evidence.
    pub async fn with_diagnostics<F>(&mut self, body: F) -> anyhow::Result<()>
    where
        F: AsyncFnOnce(&mut Node) -> anyhow::Result<()>,
    {
        match body(self).await {
            Ok(()) => Ok(()),
            Err(e) => {
                let dump = Diagnostics::collect(self).await;
                Err(e.context(format!("\n{dump}")))
            }
        }
    }
}

/// The address, pin and credential a host's [`HostSpec`] names, read from the
/// rig's disk.
///
/// The files are the *rig's* (the operator's side of the line the root
/// `CLAUDE.md` draws): the harness reads its own credential here and never
/// writes anything the node is expected to read.
fn host_endpoint(host: &HostSpec) -> anyhow::Result<Endpoint> {
    let addr = host
        .address
        .parse()
        .with_context(|| format!("parsing address {:?}", host.address))?;
    Endpoint::load(
        addr,
        &host.identity,
        host.cert.as_deref(),
        host.node_key.as_deref(),
    )
}

impl Deref for Node {
    type Target = Client;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl DerefMut for Node {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.client
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The count a host reset is withheld on: a live connection is counted
    /// for exactly as long as it lives, however many there are, so a reset
    /// is neither refused for a connection long gone nor taken under one
    /// still held.
    #[test]
    fn a_live_connection_is_counted_until_dropped() {
        let before = LiveConnection::count();
        let a = LiveConnection::open();
        let b = LiveConnection::open();
        assert_eq!(LiveConnection::count(), before + 2);
        drop(a);
        assert_eq!(LiveConnection::count(), before + 1);
        drop(b);
        assert_eq!(LiveConnection::count(), before);
    }

    fn host(identity: PathBuf) -> HostSpec {
        // Nothing listens here; the attach must not get that far.
        host_at(identity, "127.0.0.1:9".to_string())
    }

    fn host_at(identity: PathBuf, address: String) -> HostSpec {
        HostSpec {
            role: "gateway".to_string(),
            address,
            deploy: "root@127.0.0.1".to_string(),
            identity,
            cert: None,
            node_key: None,
        }
    }

    /// A credential the rig does not have is a configuration fault, not a node
    /// that has not come up yet: the attach fails at once, naming the file,
    /// rather than retrying a read that cannot succeed for [`ATTACH_TIMEOUT`].
    #[tokio::test]
    async fn a_missing_identity_fails_at_once_naming_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.seed");

        let started = Instant::now();
        let err = Node::attach_host(&host(path.clone())).await.err().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "retried a missing credential for {:?}",
            started.elapsed()
        );
        let chain = format!("{err:#}");
        assert!(chain.contains(&path.display().to_string()), "{chain}");
        assert!(chain.contains("gateway"), "{chain}");
    }

    /// A host that accepts the connection and then says nothing (a wedged
    /// `wayfinder-tap`, or a listener behind a NanoPi dropping packets) must
    /// not hang the run: the attach gives up at its deadline, naming the role
    /// and the address, because one attempt in flight is bounded too.
    #[tokio::test]
    async fn a_silent_host_fails_at_the_deadline_naming_role_and_address() {
        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("identity.seed");
        std::fs::write(&seed, [7u8; 32]).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        // Accept every connection and hold it open without writing a byte.
        let silent = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let budget = Duration::from_millis(500);
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            budget + Duration::from_secs(3),
            Node::attach_host_within(&host_at(seed, address.clone()), budget),
        )
        .await;
        silent.abort();

        let err = match outcome {
            Err(_) => panic!(
                "attach to a silent host was still waiting {:?} after its {budget:?} deadline",
                started.elapsed() - budget
            ),
            Ok(Ok(_)) => panic!("attached to a host that never answered"),
            Ok(Err(e)) => e,
        };
        let chain = format!("{err:#}");
        assert!(chain.contains("gateway"), "{chain}");
        assert!(chain.contains(&address), "{chain}");
    }
}
