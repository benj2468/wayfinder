//! Recover once: design 43 §4.7 step 5.
//!
//! A board that stops answering mid-test (the HardFault this suite
//! reproduces, a wedged USB stack on the board) leaves every later test on it
//! failing for a reason that has nothing to do with them. The rig's nextest
//! profile retries a failed test once (`.config/nextest.toml`, `profile.hil`),
//! and on that retry, and only then, [`Node::attach`](crate::Node::attach)
//! power-cycles a board that does not answer instead of failing straight away.
//!
//! Three rules keep this from hiding anything:
//!
//! - **Only on a retry.** On a test's first try a board that does not answer
//!   is a failure, full stop. The retry is nextest's (`NEXTEST_ATTEMPT`), so
//!   a pass that needed it is already a flake in the JUnit, and
//!   [`crate::report`] fails the run on a flake. Recovery changes what the
//!   retry can learn, never the verdict.
//! - **Once.** One power-cycle per try. A board that stops answering again
//!   after it was recovered is a failure.
//! - **Said out loud.** A recovery prints a [`RECOVERED_PREFIX`] line once
//!   it knows how it went ([`CycleOutcome`], [`HostResetOutcome`]), which [`crate::report`] lifts
//!   into the summary next to the test's result, so a reader knows a board was
//!   cut mid-run, whether it came back, or that the rig could not cut it at
//!   all.
//!
//! A board with no `power` table is never "recovered" by a reset instead
//! (design 43 §4.5): its retry fails, and the error says why it was not
//! recovered.
//!
//! **The rig's USB host is the exception to "only on a retry"** ([`HostReset`]).
//! A board the host stopped enumerating is most likely the rig failing, not
//! the board, so resetting the host controller is allowed on any try. It is
//! still once per try and still said out loud, and it is taken only for a
//! board known to be gone from the bus: one still enumerated but silent is
//! the board's own problem, which a host reset would hide. A pass that needed
//! one is not clean either ([`crate::report::Verdict::Recovered`]), since a
//! firmware that wedges its own USB stack also drops off the bus. A try may
//! both reset the host and, on a retry, power-cycle a board.

use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use anyhow::Context;

use crate::inventory::PowerSpec;

/// The environment variable nextest sets to the 1-based try number of the
/// test it runs.
pub const ATTEMPT_ENV: &str = "NEXTEST_ATTEMPT";

/// The line prefix a recovery prints, which [`crate::report`] collects.
pub const RECOVERED_PREFIX: &str = "RECOVERED: ";

/// What to do about a board that did not answer its management port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// This is the test's first try: the board not answering is the result.
    FirstTry,
    /// A retry, and the board has a switched port: cut its power, restore it,
    /// and attach again.
    PowerCycle,
    /// A retry, but the board has no `power` table, so it cannot be recovered
    /// and the retry fails.
    NoPower,
    /// A retry that already power-cycled a board once: recover once, not
    /// until it works.
    AlreadyRecovered,
}

/// Decide what to do about a board that did not answer, on try `attempt`
/// (1-based), with `power` its inventory's `power` table, and `already`
/// whether this try has power-cycled a board before.
pub fn plan(attempt: u32, power: Option<&PowerSpec>, already: bool) -> Recovery {
    match (attempt, power, already) {
        (0 | 1, _, _) => Recovery::FirstTry,
        (_, _, true) => Recovery::AlreadyRecovered,
        (_, None, false) => Recovery::NoPower,
        (_, Some(_), false) => Recovery::PowerCycle,
    }
}

/// The try number in `value`, nextest's [`ATTEMPT_ENV`]. Absent or
/// unparseable reads as the first try: outside nextest there is no retry, so
/// nothing may be recovered.
pub fn attempt_from(value: Option<&str>) -> u32 {
    value
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(1)
}

/// This process's try number, from the environment.
pub fn current_attempt() -> u32 {
    attempt_from(std::env::var(ATTEMPT_ENV).ok().as_deref())
}

/// How a power-cycle went, which decides what its [`RECOVERED_PREFIX`] line
/// may claim.
///
/// The line is printed only once this is known, so the summary never reports
/// a recovery that did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleOutcome {
    /// The board was power-cycled and answered its management port again.
    Answered,
    /// The board was power-cycled, but did not answer after it.
    StillSilent,
    /// `uhubctl` failed, so the board's power was never cut: a rig fault.
    RigFault,
}

/// The line a power-cycle of board `role`, on `power`'s port, prints once its
/// `outcome` is known.
///
/// Every outcome prints one, under the same prefix, because each is something
/// the summary's reader needs: that a board was cut mid-run, or that the rig
/// tried and could not cut it.
pub fn recovered_line(role: &str, power: &PowerSpec, outcome: CycleOutcome) -> String {
    let port = format!("hub {} port {}", power.hub, power.port);
    match outcome {
        CycleOutcome::Answered => format!(
            "{RECOVERED_PREFIX}board {role:?} stopped answering, so it was power-cycled \
             ({port}) on this retry and answered again"
        ),
        CycleOutcome::StillSilent => format!(
            "{RECOVERED_PREFIX}board {role:?} stopped answering, so it was power-cycled \
             ({port}) on this retry, but did not answer after it"
        ),
        CycleOutcome::RigFault => format!(
            "{RECOVERED_PREFIX}board {role:?} stopped answering, and the rig could not \
             power-cycle it ({port}): a rig fault, so its power was never cut"
        ),
    }
}

/// Whether this process has power-cycled a board to recover it. One test runs
/// per process under nextest, so this is per try.
static RECOVERED: AtomicBool = AtomicBool::new(false);

/// Whether a board was recovered in this try already.
pub(crate) fn already_recovered() -> bool {
    RECOVERED.load(Ordering::SeqCst)
}

/// Record that a board was recovered in this try.
pub(crate) fn mark_recovered() {
    RECOVERED.store(true, Ordering::SeqCst);
}

/// The environment variable naming the directory where the rig takes
/// requests to reset its USB host controller (`nix/machines/hil-rig`'s
/// `hil-usb-reset` path unit). Unset, as at a desk, there is no host reset.
///
/// The directory is the rig's (root-owned): the job can only read it. It
/// writes its request into `ask/` inside it, the one place it
/// may write. The split is what stops a job from aiming the root service's
/// writes (`error`) at a file of its choosing with a symlink.
pub const HOST_RESET_DIR_ENV: &str = "WAYFINDER_HIL_USB_RESET";

/// The job-writable directory, inside [`HOST_RESET_DIR_ENV`]'s, that a request
/// is made in.
pub(crate) const HOST_RESET_ASK_DIR: &str = "ask";

/// The file in [`HOST_RESET_ASK_DIR`] whose appearance asks the rig for a host
/// reset. The rig's path unit watches for the same name.
pub(crate) const HOST_RESET_REQUEST: &str = "request";

/// The file the rig renames a request it claims to, in the rig's own
/// directory, and removes once it is done with the reset. The rename is one
/// step, so a request is either still the job's to withdraw or the rig's to
/// carry out, never both.
pub(crate) const HOST_RESET_TAKEN: &str = "taken";

/// The file in the rig's directory where it says why a host reset failed,
/// written before it removes [`HOST_RESET_TAKEN`]. The rig clears it when it
/// claims a request, so an earlier failure is never blamed on a later one.
pub(crate) const HOST_RESET_ERROR: &str = "error";

/// How long the rig gets to claim and carry out a host-reset request: its
/// `hil-usb-reset` service (`nix/machines/hil-rig/hil-run.nix`) took about
/// 5 s on the rig.
pub(crate) const HOST_RESET_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether a board's USB device is enumerated, as far as the host can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusPresence {
    /// A device with the board's serial is enumerated.
    Present,
    /// The bus listing was read whole and no device has the board's serial.
    Absent,
    /// The listing could not be read, or some device's serial could not:
    /// the board may be that device.
    Unknown,
}

/// Whether a USB device with serial `serial` is enumerated under `devices_dir`
/// (normally [`crate::discover::USB_DEVICES_DIR`]).
///
/// The device, not its tty: a board whose firmware dropped its CDC-ACM
/// interface is still on the bus, and its silence is the firmware's.
///
/// Stricter than [`crate::discover::enumerate_usb`], which is for finding
/// boards and so reads an unreadable attribute as empty and a missing listing
/// as an empty bus. Here either would claim a board vanished on no evidence,
/// so both are [`BusPresence::Unknown`]. Only a missing `serial` attribute is
/// ordinary: hubs and interfaces have none.
pub fn bus_presence(devices_dir: &Path, serial: &str) -> BusPresence {
    let Ok(entries) = std::fs::read_dir(devices_dir) else {
        return BusPresence::Unknown;
    };
    let mut unsure = false;
    for entry in entries {
        let Ok(entry) = entry else {
            unsure = true;
            continue;
        };
        match std::fs::read_to_string(entry.path().join("serial")) {
            Ok(s) if s.trim() == serial => return BusPresence::Present,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unsure = true,
        }
    }
    if unsure {
        BusPresence::Unknown
    } else {
        BusPresence::Absent
    }
}

/// What to do about a board that did not answer, as far as the rig's USB host
/// is concerned.
///
/// A board can stop answering because the *host* stopped enumerating it: the
/// Pi rig's `dwc2` controller wedges a full-speed device's port after it drops
/// off the bus abruptly, which a probe reset does every time. Power-cycling
/// the board never clears that; rebinding the host controller does. That cuts
/// no board's power and touches the board only through its USB links (though
/// every device on the bus re-enumerates, and the Pi's Ethernet with them),
/// so a hung firmware is just as silent afterwards. That is why it may run on
/// any try, where a power-cycle may not. A pass after it is still not clean
/// ([`crate::report::Verdict::Recovered`]): a firmware that wedges its own USB
/// stack drops off the bus too, and the reset revives that as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostReset<'a> {
    /// The board's USB device is still on the bus, so the host is enumerating
    /// it and the silence is the board's own: no host reset.
    OnBus,
    /// Whether the board is on the bus could not be told: no host reset,
    /// which is never taken on a guess.
    Unsure,
    /// The board is gone from the bus, but nothing here can reset the host
    /// (no [`HOST_RESET_DIR_ENV`]).
    Unavailable,
    /// The test holds `open` other connections, which a host reset would cut
    /// from under it: every device on the bus re-enumerates, and on the Pi so
    /// does its Ethernet. Their next request would fail as if their node had.
    OthersOpen {
        /// How many other connections are open.
        open: usize,
    },
    /// The board is gone from the bus and nothing stands in the way: ask the
    /// rig at `dir` for a reset, once per try, and attach again.
    Reset {
        /// The rig's host-reset directory ([`HOST_RESET_DIR_ENV`]).
        dir: &'a Path,
    },
}

/// What [`host_reset_plan`] decides from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostResetCase<'a> {
    /// Whether the board's USB device is enumerated ([`bus_presence`]).
    pub presence: BusPresence,
    /// The rig's host-reset directory, if it offers one
    /// ([`HOST_RESET_DIR_ENV`]).
    pub dir: Option<&'a Path>,
    /// How many other management connections this test holds open.
    pub open_connections: usize,
}

/// Decide whether to reset the rig's USB host for a board that did not
/// answer. [`HostReset::Reset`] only for a board known to be gone from the
/// bus, where the rig offers a reset and no other connection is open. Once
/// per try is the caller's to keep (`take_once`).
pub fn host_reset_plan(case: HostResetCase<'_>) -> HostReset<'_> {
    match (case.presence, case.dir, case.open_connections) {
        (BusPresence::Present, _, _) => HostReset::OnBus,
        (BusPresence::Unknown, _, _) => HostReset::Unsure,
        (BusPresence::Absent, None, _) => HostReset::Unavailable,
        (BusPresence::Absent, Some(_), open @ 1..) => HostReset::OthersOpen { open },
        (BusPresence::Absent, Some(dir), 0) => HostReset::Reset { dir },
    }
}

/// The host-reset directory in `value`, [`HOST_RESET_DIR_ENV`]'s value. Absent
/// or empty means the rig offers no host reset.
pub fn host_reset_dir_from(value: Option<&str>) -> Option<PathBuf> {
    value.filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// This process's host-reset directory, from the environment.
pub fn host_reset_dir() -> Option<PathBuf> {
    host_reset_dir_from(std::env::var(HOST_RESET_DIR_ENV).ok().as_deref())
}

/// Ask the rig at `dir` to reset its USB host, and wait up to `timeout` for it
/// to finish.
///
/// The request is `ask/request`. The rig claims it by renaming it to `taken`
/// and removes that once the reset is done, after writing `error` if it
/// failed, which is then this call's error.
///
/// A request the rig has not claimed by the deadline is withdrawn, and since
/// the claim is one rename, a withdrawn request is never carried out. One it
/// claimed but has not finished cannot be withdrawn, and the error says the
/// reset may still land under a later test. Anything that cannot be read
/// along the way is a rig fault, never a success.
pub fn request_host_reset(dir: &Path, timeout: Duration) -> anyhow::Result<()> {
    let request = dir.join(HOST_RESET_ASK_DIR).join(HOST_RESET_REQUEST);
    let taken = dir.join(HOST_RESET_TAKEN);
    let error = dir.join(HOST_RESET_ERROR);
    let deadline = Instant::now() + timeout;
    let left = || deadline.saturating_duration_since(Instant::now());
    let poll = Duration::from_millis(100);

    std::fs::write(&request, b"").with_context(|| {
        format!(
            "asking the rig for a USB host reset at {}",
            request.display()
        )
    })?;
    let (claimed, unreadable) = wait_while_exists(&request, left(), poll);
    if let Some(e) = unreadable {
        let _ = std::fs::remove_file(&request);
        anyhow::bail!(
            "could not tell whether the rig took the USB host reset requested at {}: {e}: a \
             rig fault",
            request.display()
        );
    }
    if !claimed {
        match std::fs::remove_file(&request) {
            // Withdrawn before the rig claimed it, so it never will.
            Ok(()) => anyhow::bail!(
                "the rig did not take the USB host reset requested at {} within {timeout:?}: \
                 a rig fault (see `journalctl -t hil-usb-reset` and `systemctl status \
                 hil-usb-reset.path` on the rig)",
                request.display()
            ),
            // Claimed at the deadline: wait on it as claimed.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => anyhow::bail!(
                "the rig did not take the USB host reset requested at {} within {timeout:?}, \
                 and the request could not be withdrawn ({e}), so the rig may still reset its \
                 host under a later test: a rig fault",
                request.display()
            ),
        }
    }
    let (finished, unreadable) = wait_while_exists(&taken, left(), poll);
    if let Some(e) = unreadable {
        anyhow::bail!(
            "could not tell whether the rig finished its USB host reset ({}: {e}): a rig fault",
            taken.display()
        );
    }
    if !finished {
        anyhow::bail!(
            "the rig took the USB host reset but did not finish it within {timeout:?}, so it \
             may still land under a later test: a rig fault (see `journalctl -t \
             hil-usb-reset` on the rig)"
        );
    }
    match std::fs::read_to_string(&error) {
        Ok(why) => anyhow::bail!(
            "the rig could not reset its USB host: {}: a rig fault",
            why.trim()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => anyhow::bail!(
            "could not read whether the rig's USB host reset failed ({}: {e}): a rig fault",
            error.display()
        ),
    }
}

/// Wait up to `timeout` for `path` to stop existing. Whether it did, and the
/// error that stopped the wait if `path` could not be looked up at all.
fn wait_while_exists(
    path: &Path,
    timeout: Duration,
    poll: Duration,
) -> (bool, Option<std::io::Error>) {
    let mut failed = None;
    let gone = wait_until(timeout, poll, || match path.try_exists() {
        Ok(exists) => !exists,
        Err(e) => {
            failed = Some(e);
            true
        }
    });
    match failed {
        Some(e) => (false, Some(e)),
        None => (gone, None),
    }
}

/// How long a board's other USB identities (its probe) get to come back after
/// a host reset, once its management port has answered again. Every device on
/// the bus re-enumerates, and not in any order: the DK's J-Link trails its
/// nRF USB.
pub(crate) const HOST_RESET_SETTLE: Duration = Duration::from_secs(20);

/// Call `ready` every `poll` until it says yes, for at most `timeout`. Whether
/// it ever did. `ready` is always called at least once.
pub fn wait_until(timeout: Duration, poll: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if ready() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(poll);
    }
}

/// How a USB host reset for a silent board went, or why none was taken where
/// the board had vanished. Decides what its [`RECOVERED_PREFIX`] line may
/// claim, and what the attach does next ([`HostResetOutcome::after`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostResetOutcome {
    /// The rig reset its host, and the board answered again with its probe
    /// back.
    Answered,
    /// The rig reset its host, but the board did not answer after it.
    StillSilent,
    /// The rig reset its host and the board answered, but its debug probe was
    /// not re-enumerated: the host failing, so a rig fault.
    ProbeMissing,
    /// The rig did not carry out the reset: it failed (perhaps after cutting
    /// the board's USB link), never claimed the request, or did not finish.
    /// A rig fault.
    RigFault,
    /// No reset was taken, because the test holds `open` other connections a
    /// reset would cut.
    Withheld {
        /// How many other connections were open.
        open: usize,
    },
}

/// An error that says the rig failed, not the code under test (design 43
/// goal 4): a USB host reset the rig did not carry out, a probe that did not
/// come back after one, a power cut that never happened.
///
/// It is attached as the outermost context of the error it explains, so the
/// error reads as before, and a caller that has to tell the two apart (`hil
/// flash`'s exit status) asks [`is_rig_fault`] rather than matching message
/// text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RigFault(pub String);

impl std::fmt::Display for RigFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RigFault {}

/// Whether `error` was marked a [`RigFault`] at any layer of its context.
pub fn is_rig_fault(error: &anyhow::Error) -> bool {
    error.downcast_ref::<RigFault>().is_some()
}

/// What an attach does after a host reset ([`HostResetOutcome::after`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterReset {
    /// The board is back, whole: the attach succeeds.
    Attached,
    /// The board is still silent: on to the power-cycle rules ([`plan`]), as
    /// if no reset had been offered.
    CarryOn,
    /// The rig failed: the attach fails as a rig fault, without a
    /// power-cycle, which would not fix the host.
    RigFault,
}

impl HostResetOutcome {
    /// What the attach does next.
    pub fn after(self) -> AfterReset {
        match self {
            HostResetOutcome::Answered => AfterReset::Attached,
            HostResetOutcome::StillSilent | HostResetOutcome::Withheld { .. } => {
                AfterReset::CarryOn
            }
            HostResetOutcome::ProbeMissing | HostResetOutcome::RigFault => AfterReset::RigFault,
        }
    }
}

/// How a host reset went, from whether the rig carried it out (`reset`),
/// whether the board then answered its management port (`answered`), and
/// whether its probe, if it has one, came back (`probe_back`; true for a
/// board without one).
pub fn host_reset_outcome(reset: bool, answered: bool, probe_back: bool) -> HostResetOutcome {
    match (reset, answered, probe_back) {
        (false, _, _) => HostResetOutcome::RigFault,
        (true, false, _) => HostResetOutcome::StillSilent,
        (true, true, false) => HostResetOutcome::ProbeMissing,
        (true, true, true) => HostResetOutcome::Answered,
    }
}

/// The line a host reset for board `role` prints once its `outcome` is known,
/// under [`RECOVERED_PREFIX`] so [`crate::report`] puts it in the summary
/// beside the test's result, the health step's included.
pub fn host_reset_line(role: &str, outcome: HostResetOutcome) -> String {
    match outcome {
        HostResetOutcome::Answered => format!(
            "{RECOVERED_PREFIX}board {role:?} vanished from the USB bus, so the rig reset its \
             USB host and it answered again"
        ),
        HostResetOutcome::StillSilent => format!(
            "{RECOVERED_PREFIX}board {role:?} vanished from the USB bus, so the rig reset its \
             USB host, but the board did not come back"
        ),
        HostResetOutcome::ProbeMissing => format!(
            "{RECOVERED_PREFIX}board {role:?} vanished from the USB bus, so the rig reset its \
             USB host; the board answered again, but its probe was not re-enumerated: a rig \
             fault"
        ),
        HostResetOutcome::RigFault => format!(
            "{RECOVERED_PREFIX}board {role:?} vanished from the USB bus, and the rig could not \
             reset its USB host: a rig fault"
        ),
        HostResetOutcome::Withheld { open } => format!(
            "{RECOVERED_PREFIX}board {role:?} vanished from the USB bus, but the rig did not \
             reset its USB host, because the test held {open} other connection(s) a reset \
             would cut"
        ),
    }
}

/// Whether this process has asked for a reset of the rig's USB host. Per try,
/// as [`RECOVERED`] is.
pub(crate) static HOST_RESET_DONE: AtomicBool = AtomicBool::new(false);

/// Whether this process's host reset was carried out: every device on the bus
/// re-enumerated, so every probed board attached after it waits for its probe
/// too, not only the board that asked.
pub(crate) static HOST_WAS_RESET: AtomicBool = AtomicBool::new(false);

/// Set `flag`, and say whether this call was the one that set it: check and
/// set in one step, so "once" cannot be raced or forgotten.
pub(crate) fn take_once(flag: &AtomicBool) -> bool {
    !flag.swap(true, Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn power() -> PowerSpec {
        PowerSpec {
            hub: "1-1.2".into(),
            port: 3,
        }
    }

    #[test]
    fn a_first_try_is_never_recovered() {
        assert_eq!(plan(1, Some(&power()), false), Recovery::FirstTry);
        assert_eq!(plan(1, None, false), Recovery::FirstTry);
    }

    #[test]
    fn a_retry_power_cycles_a_switched_board() {
        assert_eq!(plan(2, Some(&power()), false), Recovery::PowerCycle);
        assert_eq!(plan(3, Some(&power()), false), Recovery::PowerCycle);
    }

    #[test]
    fn a_retry_never_resets_a_board_without_power_instead() {
        assert_eq!(plan(2, None, false), Recovery::NoPower);
    }

    #[test]
    fn a_retry_recovers_once() {
        assert_eq!(plan(2, Some(&power()), true), Recovery::AlreadyRecovered);
    }

    #[test]
    fn outside_nextest_is_a_first_try() {
        assert_eq!(attempt_from(None), 1);
        assert_eq!(attempt_from(Some("")), 1);
        assert_eq!(attempt_from(Some("two")), 1);
        assert_eq!(attempt_from(Some("0")), 1);
        assert_eq!(attempt_from(Some("2")), 2);
    }

    /// The retry is what recovery hangs off: without it a wedged board
    /// fails its test and nothing is ever recovered. Exactly one, because
    /// recovery is once (design 43 §4.7 step 5), and a second retry would
    /// only re-run a test against a board already cut once.
    #[test]
    fn the_rig_profile_retries_a_failed_test_once() {
        let config: toml::Table = include_str!("../../../.config/nextest.toml")
            .parse()
            .unwrap();
        let retries = config["profile"]["hil"].get("retries");
        assert_eq!(
            retries.and_then(toml::Value::as_integer),
            Some(1),
            "profile.hil.retries"
        );
    }

    const CYCLE_OUTCOMES: [CycleOutcome; 3] = [
        CycleOutcome::Answered,
        CycleOutcome::StillSilent,
        CycleOutcome::RigFault,
    ];

    #[test]
    fn the_recovered_line_names_the_board_and_its_port() {
        for outcome in CYCLE_OUTCOMES {
            let line = recovered_line("alpha", &power(), outcome);
            assert!(line.starts_with(RECOVERED_PREFIX), "{line}");
            assert!(!line.contains('\n'), "{line}");
            assert!(line.contains("\"alpha\""), "{line}");
            assert!(line.contains("hub 1-1.2 port 3"), "{line}");
        }
    }

    #[test]
    fn a_cycle_that_brought_the_board_back_says_so() {
        let line = recovered_line("alpha", &power(), CycleOutcome::Answered);
        assert!(line.contains("was power-cycled"), "{line}");
        assert!(line.contains("answered again"), "{line}");
    }

    /// The board's power *was* cut, and a reader must still learn that: a
    /// test that failed after it ran against a freshly booted board.
    #[test]
    fn a_cycle_that_did_not_bring_the_board_back_still_says_it_was_cut() {
        let line = recovered_line("alpha", &power(), CycleOutcome::StillSilent);
        assert!(line.contains("was power-cycled"), "{line}");
        assert!(line.contains("did not answer after it"), "{line}");
        assert!(!line.contains("answered again"), "{line}");
    }

    /// The principal's round-1 finding on #328: the line used to be printed
    /// before `uhubctl` ran, so a rig fault still read as a power-cycle in
    /// the summary.
    #[test]
    fn a_failed_cycle_never_claims_a_power_cycle() {
        let line = recovered_line("alpha", &power(), CycleOutcome::RigFault);
        assert!(!line.contains("was power-cycled"), "{line}");
        assert!(line.contains("rig fault"), "{line}");
        assert!(line.contains("never cut"), "{line}");
    }

    // The rig's USB host reset: for a board the host stopped enumerating,
    // which no power-cycle of the board clears.

    fn case(presence: BusPresence, dir: Option<&Path>, open: usize) -> HostResetCase<'_> {
        HostResetCase {
            presence,
            dir,
            open_connections: open,
        }
    }

    /// Where the rig offers a host reset.
    fn offered() -> Option<&'static Path> {
        Some(Path::new("/run/hil-usb-reset"))
    }

    #[test]
    fn a_board_still_on_the_bus_is_not_the_hosts_fault() {
        // Present but silent is the board's own problem (a hung firmware):
        // resetting the host would only hide it.
        assert_eq!(
            host_reset_plan(case(BusPresence::Present, offered(), 0)),
            HostReset::OnBus
        );
    }

    #[test]
    fn a_board_gone_from_the_bus_resets_the_host_on_any_try() {
        // No attempt number: the rig repairing itself may run on a first try.
        assert_eq!(
            host_reset_plan(case(BusPresence::Absent, offered(), 0)),
            HostReset::Reset {
                dir: Path::new("/run/hil-usb-reset")
            }
        );
    }

    #[test]
    fn a_bus_that_could_not_be_read_is_never_reset_on_a_guess() {
        assert_eq!(
            host_reset_plan(case(BusPresence::Unknown, offered(), 0)),
            HostReset::Unsure
        );
    }

    #[test]
    fn no_host_reset_where_the_rig_offers_none() {
        // A desk run has no `WAYFINDER_HIL_USB_RESET`.
        assert_eq!(
            host_reset_plan(case(BusPresence::Absent, None, 0)),
            HostReset::Unavailable
        );
    }

    #[test]
    fn no_host_reset_under_another_open_connection() {
        // Every device on the bus re-enumerates, so a board this test already
        // holds would lose its port and fail as if its firmware had.
        assert_eq!(
            host_reset_plan(case(BusPresence::Absent, offered(), 1)),
            HostReset::OthersOpen { open: 1 }
        );
    }

    #[test]
    fn the_host_is_reset_only_for_a_vanished_board_with_nothing_else_open() {
        // The safety property, over every input, however the arms are ordered.
        for presence in [
            BusPresence::Present,
            BusPresence::Absent,
            BusPresence::Unknown,
        ] {
            for dir in [None, offered()] {
                for open in [0, 1, 2] {
                    let plan = host_reset_plan(case(presence, dir, open));
                    let should = presence == BusPresence::Absent && dir.is_some() && open == 0;
                    assert_eq!(
                        matches!(plan, HostReset::Reset { .. }),
                        should,
                        "{presence:?} {dir:?} {open}: {plan:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_host_reset_is_taken_once() {
        let flag = AtomicBool::new(false);
        assert!(take_once(&flag));
        assert!(!take_once(&flag));
    }

    /// A sysfs USB device directory: `name/serial` holding `serial`, or no
    /// `serial` attribute at all for `None` (as a hub has none).
    fn device(root: &Path, name: &str, serial: Option<&str>) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(serial) = serial {
            std::fs::write(dir.join("serial"), format!("{serial}\n")).unwrap();
        }
    }

    #[test]
    fn a_board_is_on_the_bus_by_its_usb_device_not_its_tty() {
        // A board whose firmware dropped its CDC interface is still enumerated:
        // its fault, not the host's. No tty is consulted at all.
        let bus = tempfile::tempdir().unwrap();
        device(bus.path(), "1-1.1", None);
        device(bus.path(), "1-1.2", Some("DA182C334BC4"));
        assert_eq!(
            bus_presence(bus.path(), "DA182C334BC4"),
            BusPresence::Present
        );
        assert_eq!(
            bus_presence(bus.path(), "BE6473473CF1"),
            BusPresence::Absent
        );
    }

    #[test]
    fn a_device_without_a_serial_is_not_doubt() {
        // Hubs and interfaces carry no `serial`; their absence says nothing.
        let bus = tempfile::tempdir().unwrap();
        device(bus.path(), "1-1", None);
        device(bus.path(), "1-1:1.0", None);
        assert_eq!(
            bus_presence(bus.path(), "DA182C334BC4"),
            BusPresence::Absent
        );
    }

    #[test]
    fn a_serial_that_cannot_be_read_is_doubt_not_absence() {
        // The board may be the device whose serial would not read (a device
        // mid-remove, or a firmware too hung to answer the descriptor
        // request): calling it vanished would reset the host on a guess.
        let bus = tempfile::tempdir().unwrap();
        // A directory where the attribute should be: reading it fails, and
        // not with NotFound.
        std::fs::create_dir_all(bus.path().join("1-1.2").join("serial")).unwrap();
        assert_eq!(
            bus_presence(bus.path(), "DA182C334BC4"),
            BusPresence::Unknown
        );
        // But a board found elsewhere is found.
        device(bus.path(), "1-1.3", Some("DA182C334BC4"));
        assert_eq!(
            bus_presence(bus.path(), "DA182C334BC4"),
            BusPresence::Present
        );
    }

    #[test]
    fn a_bus_listing_that_is_not_there_is_doubt_not_an_empty_bus() {
        let bus = tempfile::tempdir().unwrap();
        assert_eq!(
            bus_presence(&bus.path().join("not-there"), "DA182C334BC4"),
            BusPresence::Unknown
        );
    }

    #[test]
    fn the_reset_directory_comes_from_the_rig() {
        assert_eq!(host_reset_dir_from(None), None);
        assert_eq!(host_reset_dir_from(Some("")), None);
        assert_eq!(
            host_reset_dir_from(Some("/run/hil-usb-reset")),
            Some(PathBuf::from("/run/hil-usb-reset"))
        );
    }

    /// The directories the rig's tmpfiles rules make: the root-owned status
    /// directory and, inside it, the job's own request directory.
    fn rig_dirs() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(HOST_RESET_ASK_DIR)).unwrap();
        dir
    }

    /// Stands in for the rig's `hil-usb-reset` service: once the request
    /// appears, claim it by renaming it to [`HOST_RESET_TAKEN`] (one atomic
    /// step, so a withdrawn request is never acted on), run `serve` on the
    /// directory, then drop the claim. Panics rather than hanging if the
    /// request never appears.
    fn rig(dir: &Path, serve: impl FnOnce(&Path) + Send + 'static) -> std::thread::JoinHandle<()> {
        let dir = dir.to_path_buf();
        std::thread::spawn(move || {
            let request = dir.join(HOST_RESET_ASK_DIR).join(HOST_RESET_REQUEST);
            assert!(
                wait_until(Duration::from_secs(5), Duration::from_millis(10), || {
                    request.exists()
                }),
                "no request appeared"
            );
            let _ = std::fs::remove_file(dir.join(HOST_RESET_ERROR));
            std::fs::rename(&request, dir.join(HOST_RESET_TAKEN)).unwrap();
            serve(&dir);
            std::fs::remove_file(dir.join(HOST_RESET_TAKEN)).unwrap();
        })
    }

    #[test]
    fn a_reset_request_waits_for_the_rig_to_finish_it() {
        let dir = rig_dirs();
        let rig = rig(dir.path(), |_| {
            std::thread::sleep(Duration::from_millis(200));
        });
        request_host_reset(dir.path(), Duration::from_secs(5)).unwrap();
        // Not merely claimed: the rig was done with it before this returned.
        assert!(!dir.path().join(HOST_RESET_TAKEN).exists());
        rig.join().unwrap();
    }

    #[test]
    fn a_rig_that_fails_the_reset_says_why() {
        let dir = rig_dirs();
        let rig = rig(dir.path(), |dir| {
            std::fs::write(
                dir.join(HOST_RESET_ERROR),
                "no USB controller bound to dwc2",
            )
            .unwrap();
        });
        let err = request_host_reset(dir.path(), Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        rig.join().unwrap();
        assert!(err.contains("no USB controller bound to dwc2"), "{err}");
        assert!(err.contains("rig fault"), "{err}");
    }

    #[test]
    fn a_reset_request_the_rig_never_takes_is_withdrawn_and_a_rig_fault() {
        let dir = rig_dirs();
        let err = request_host_reset(dir.path(), Duration::from_millis(200))
            .unwrap_err()
            .to_string();
        assert!(err.contains("did not take"), "{err}");
        assert!(err.contains("journalctl -t hil-usb-reset"), "{err}");
        // Withdrawn, so a rig that has not yet claimed it never will.
        assert!(
            !dir.path()
                .join(HOST_RESET_ASK_DIR)
                .join(HOST_RESET_REQUEST)
                .exists()
        );
    }

    /// The rig claimed the request and is still resetting at the deadline.
    /// That must not read as "never taken": the reset is under way and may
    /// land under a later test, which the error has to say.
    #[test]
    fn a_reset_the_rig_took_but_did_not_finish_says_it_may_still_land() {
        let dir = rig_dirs();
        let release = std::sync::Arc::new(std::sync::Barrier::new(2));
        let held = release.clone();
        let rig = rig(dir.path(), move |_| {
            held.wait();
        });
        let err = request_host_reset(dir.path(), Duration::from_millis(300))
            .unwrap_err()
            .to_string();
        release.wait();
        rig.join().unwrap();
        assert!(err.contains("did not finish"), "{err}");
        assert!(err.contains("later test"), "{err}");
        assert!(!err.contains("did not take"), "{err}");
    }

    /// An `error` the harness cannot read is not "no error": the reset may
    /// well have failed, and the reason is the rig's to report.
    #[test]
    fn an_error_that_cannot_be_read_is_a_rig_fault_not_a_success() {
        let dir = rig_dirs();
        let rig = rig(dir.path(), |dir| {
            // A directory where the error file should be: reading it fails,
            // and not with NotFound.
            std::fs::create_dir(dir.join(HOST_RESET_ERROR)).unwrap();
        });
        let err = request_host_reset(dir.path(), Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        rig.join().unwrap();
        assert!(err.contains("rig fault"), "{err}");
        assert!(err.contains(HOST_RESET_ERROR), "{err}");
    }

    #[test]
    fn a_reset_request_that_cannot_be_written_names_where() {
        // No request directory: the rig has no tmpfiles rule for one.
        let dir = tempfile::tempdir().unwrap();
        let err = request_host_reset(dir.path(), Duration::from_millis(200))
            .unwrap_err()
            .to_string();
        assert!(err.contains(HOST_RESET_ASK_DIR), "{err}");
    }

    // A host reset re-enumerates everything on the bus, and a board's probe
    // can come back after its management port: the J-Link did, by seconds,
    // and the test's next `probe-rs reset` found no probe at all.

    #[test]
    fn waiting_until_ready_stops_at_the_first_yes() {
        let mut polls = 0;
        let ready = wait_until(Duration::from_secs(5), Duration::from_millis(1), || {
            polls += 1;
            polls == 3
        });
        assert!(ready);
        assert_eq!(polls, 3);
    }

    #[test]
    fn waiting_until_ready_gives_up_at_the_deadline() {
        let mut polls = 0;
        let ready = wait_until(Duration::from_millis(50), Duration::from_millis(5), || {
            polls += 1;
            false
        });
        assert!(!ready);
        assert!(polls >= 1);
    }

    #[test]
    fn waiting_with_no_time_left_still_asks_once() {
        let mut polls = 0;
        let ready = wait_until(Duration::ZERO, Duration::from_millis(5), || {
            polls += 1;
            true
        });
        assert!(ready);
        assert_eq!(polls, 1);
    }

    /// What a host reset leads to, from what happened: the decision
    /// [`Node::attach`](crate::Node::attach) acts on. Whether a silent board
    /// may still be power-cycled hangs on it, as does whether a missing
    /// probe stops the attach (the bug `c502f634` fixed).
    #[test]
    fn what_a_host_reset_leads_to() {
        use HostResetOutcome as O;
        // (the rig reset its host, the board answered, its probe came back)
        let table = [
            ((false, false, false), O::RigFault, AfterReset::RigFault),
            ((false, true, true), O::RigFault, AfterReset::RigFault),
            ((true, false, false), O::StillSilent, AfterReset::CarryOn),
            ((true, false, true), O::StillSilent, AfterReset::CarryOn),
            ((true, true, false), O::ProbeMissing, AfterReset::RigFault),
            ((true, true, true), O::Answered, AfterReset::Attached),
        ];
        for ((reset, answered, probe), outcome, after) in table {
            let got = host_reset_outcome(reset, answered, probe);
            assert_eq!(got, outcome, "{reset} {answered} {probe}");
            assert_eq!(got.after(), after, "{got:?}");
        }
        // A reset withheld for another open connection leaves the board to
        // the power-cycle rules, as if no reset had been offered.
        assert_eq!(O::Withheld { open: 1 }.after(), AfterReset::CarryOn);
    }

    const HOST_OUTCOMES: [HostResetOutcome; 5] = [
        HostResetOutcome::Answered,
        HostResetOutcome::StillSilent,
        HostResetOutcome::ProbeMissing,
        HostResetOutcome::RigFault,
        HostResetOutcome::Withheld { open: 2 },
    ];

    #[test]
    fn a_host_reset_line_says_what_happened() {
        for outcome in HOST_OUTCOMES {
            let line = host_reset_line("alpha", outcome);
            assert!(line.starts_with(RECOVERED_PREFIX), "{line}");
            assert!(!line.contains('\n'), "{line}");
            assert!(line.contains("board \"alpha\""), "{line}");
            assert!(line.contains("USB host"), "{line}");
        }
        let answered = host_reset_line("alpha", HostResetOutcome::Answered);
        assert!(answered.contains("answered again"), "{answered}");

        let silent = host_reset_line("alpha", HostResetOutcome::StillSilent);
        assert!(silent.contains("did not come back"), "{silent}");

        // It answered: the line must not say it did not come back.
        let probe = host_reset_line("alpha", HostResetOutcome::ProbeMissing);
        assert!(probe.contains("probe"), "{probe}");
        assert!(!probe.contains("did not come back"), "{probe}");

        let fault = host_reset_line("alpha", HostResetOutcome::RigFault);
        assert!(fault.contains("rig fault"), "{fault}");
        assert!(!fault.contains("answered again"), "{fault}");

        // Not taken: the line must not claim a reset, and must say why not.
        let withheld = host_reset_line("alpha", HostResetOutcome::Withheld { open: 2 });
        assert!(withheld.contains("did not reset"), "{withheld}");
        assert!(withheld.contains("2 other connection"), "{withheld}");
        assert!(!withheld.contains("answered again"), "{withheld}");
    }

    /// A rig fault is told from any other attach error by its type, at
    /// whatever depth of context it sits, and reads as its message.
    #[test]
    fn a_rig_fault_is_recognised_through_later_context() {
        let fault = anyhow::anyhow!("the request was never claimed")
            .context(RigFault("the rig did not reset its USB host".into()));
        assert!(is_rig_fault(&fault));
        assert_eq!(fault.to_string(), "the rig did not reset its USB host");

        let wrapped = fault.context("attaching to \"alpha\" after the flash");
        assert!(is_rig_fault(&wrapped), "{wrapped:#}");

        let silent = anyhow::anyhow!("did not answer within 10s")
            .context("board \"alpha\" vanished from the USB bus, and did not come back");
        assert!(!is_rig_fault(&silent), "{silent:#}");
    }
}
