//! Recover once: design 43 §4.7 step 5.
//!
//! A board that stops answering mid-test (the HardFault this suite
//! reproduces, a wedged USB stack) leaves every later test on it failing for a
//! reason that has nothing to do with them. The rig's nextest profile retries
//! a failed test once (`.config/nextest.toml`, `profile.hil`), and on that
//! retry, and only then, [`Node::attach`](crate::Node::attach) power-cycles a
//! board that does not answer instead of failing straight away.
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
//!   it knows how the power-cycle went ([`CycleOutcome`]), which
//!   [`crate::report`] lifts into the summary next to the flake or failure,
//!   so a reader knows a board was cut mid-run, whether it came back, or that
//!   the rig could not cut it at all.
//!
//! A board with no `power` table is never "recovered" by a reset instead
//! (design 43 §4.5): its retry fails, and the error says why it was not
//! recovered.

use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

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

/// How a recovery's power-cycle went, which decides what its
/// [`RECOVERED_PREFIX`] line may claim.
///
/// The line is printed only once this is known, so the summary never reports
/// a power-cycle that did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleOutcome {
    /// The port was cycled and the board answered its management port again.
    Answered,
    /// The port was cycled, but the board still did not answer after it.
    StillSilent,
    /// `uhubctl` failed, so the board's power was never cut: a rig fault.
    RigFault,
}

/// The line a recovery attempt on board `role`, on `power`'s port, prints
/// once its `outcome` is known.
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

    const OUTCOMES: [CycleOutcome; 3] = [
        CycleOutcome::Answered,
        CycleOutcome::StillSilent,
        CycleOutcome::RigFault,
    ];

    #[test]
    fn the_recovered_line_names_the_board_and_its_port() {
        for outcome in OUTCOMES {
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

    #[test]
    fn a_board_still_on_the_bus_is_not_the_hosts_fault() {
        // Present but silent is the board's own problem (a hung firmware):
        // resetting the host would only hide it.
        assert_eq!(host_reset_plan(true, true, false), HostReset::OnBus);
    }

    #[test]
    fn a_board_gone_from_the_bus_resets_the_host_on_any_try() {
        // No attempt number: unlike a power-cycle, this is the rig repairing
        // itself, so a first try may use it and a pass stays a pass.
        assert_eq!(host_reset_plan(false, true, false), HostReset::Reset);
    }

    #[test]
    fn no_host_reset_where_the_rig_offers_none() {
        // A desk run has no `WAYFINDER_HIL_USB_RESET`.
        assert_eq!(host_reset_plan(false, false, false), HostReset::Unavailable);
    }

    #[test]
    fn the_host_is_reset_once_per_try() {
        assert_eq!(host_reset_plan(false, true, true), HostReset::AlreadyReset);
    }

    #[test]
    fn the_reset_directory_comes_from_the_rig() {
        assert_eq!(host_reset_dir_from(None), None);
        assert_eq!(host_reset_dir_from(Some("")), None);
        assert_eq!(
            host_reset_dir_from(Some("/run/hil-usb-reset")),
            Some(std::path::PathBuf::from("/run/hil-usb-reset"))
        );
    }

    #[test]
    fn a_reset_request_waits_for_the_rig_to_take_it() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join(HOST_RESET_REQUEST);
        // Stands in for the rig's path unit: take the request once it appears.
        let rig = {
            let request = request.clone();
            std::thread::spawn(move || {
                while !request.exists() {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                std::fs::remove_file(&request).unwrap();
            })
        };
        request_host_reset(dir.path(), std::time::Duration::from_secs(5)).unwrap();
        rig.join().unwrap();
        assert!(!request.exists());
    }

    #[test]
    fn a_reset_request_the_rig_never_takes_is_a_rig_fault() {
        let dir = tempfile::tempdir().unwrap();
        let err = request_host_reset(dir.path(), std::time::Duration::from_millis(200))
            .unwrap_err()
            .to_string();
        assert!(err.contains("did not take"), "{err}");
        // Withdrawn, so a rig that wakes late does not reset the host under
        // whichever test runs next.
        assert!(!dir.path().join(HOST_RESET_REQUEST).exists());
    }

    #[test]
    fn a_host_reset_line_says_what_happened() {
        let answered = host_reset_line("alpha", CycleOutcome::Answered);
        assert!(answered.starts_with(RECOVERED_PREFIX), "{answered}");
        assert!(answered.contains("board \"alpha\""), "{answered}");
        assert!(answered.contains("USB host"), "{answered}");
        assert!(answered.contains("answered again"), "{answered}");

        let silent = host_reset_line("alpha", CycleOutcome::StillSilent);
        assert!(silent.contains("did not come back"), "{silent}");

        let fault = host_reset_line("alpha", CycleOutcome::RigFault);
        assert!(fault.contains("rig fault"), "{fault}");
        assert!(!fault.contains("answered again"), "{fault}");
    }
}
