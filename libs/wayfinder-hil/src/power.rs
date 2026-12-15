//! Judging a power cycle from what the board reports, without trusting the hub.
//!
//! A power cycle has two ways to look like it worked when it did not, and
//! each would tell the operator something false about the rig:
//!
//! - **The hub never cut power.** `uhubctl` exits 0 on a hub whose ports do
//!   not really switch, and the board just keeps running.
//! - **The board fault-reset instead.** A hub that drops the port's data
//!   lines but not VBUS can make a board fault on USB teardown, and
//!   `wayfinder_nrf`'s panic and HardFault handlers reboot through
//!   `SYSRESETREQ`. Uptime goes backwards exactly as after a power-on.
//!
//! Both are decided here, from numbers and log records, so the decision is a
//! host test and `tests/power.rs` only gathers its inputs.

use std::time::Duration;

use wayfinder_protos::wayfinder::v1alpha::LogRecord;

/// The phrase a board's report of a fault in its previous boot carries.
///
/// `wayfinder_nrf::fault::report_retained` logs a retained HardFault record or
/// panic message once, at `error!`, early in the boot after it. A real
/// power-on cannot produce one: the record lives in `.uninit` RAM, which does
/// not survive losing power, and the magic it is checked against makes the
/// random contents a powered-up SRAM holds a non-match.
pub const FAULT_REPORT_PHRASE: &str = "previous boot ended in a";

/// How far below "never restarted" the board's second uptime reading must be
/// before the board counts as having restarted.
///
/// A board that kept running reads about `before + elapsed`, where `elapsed`
/// is the host's wall clock between the two readings. What separates the two
/// can differ from zero without any restart:
///
/// - each reading is taken somewhere inside a request's round trip over USB
///   CDC, a few hundred milliseconds at worst on a loaded Pi;
/// - the dongle has no LFXO, so its uptime runs off the calibrated RC
///   oscillator (±500 ppm), and a host clock adds its own error. Over the
///   ~30 s a cycle spans (uhubctl's off time plus `ATTACH_TIMEOUT`) that is
///   tens of milliseconds, budgeted here at a generous 2% (600 ms) in case
///   calibration has not yet run.
///
/// 2 s covers both with room to spare, and is far smaller than what a real
/// restart takes off the uptime: everything the board had run before the cut.
pub const UPTIME_MARGIN: Duration = Duration::from_secs(2);

/// What a power cycle actually did to the board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PowerCycleOutcome {
    /// Uptime went backwards and the board reported no fault from the boot
    /// before: it lost power and booted cleanly.
    Restarted,
    /// Uptime kept counting: the board never lost power, so the hub port is
    /// not switchable.
    NeverRestarted,
    /// The board restarted, but through a fault reset: these are its fault
    /// reports, as logged. The hub did not necessarily cut power at all.
    FaultReset(Vec<String>),
}

impl PowerCycleOutcome {
    /// `Ok` only for a clean [`Restarted`](Self::Restarted); otherwise an
    /// error saying why the cycle does not count, for board `role`.
    ///
    /// A test that checks what survives a power cut must call this before
    /// its own assertions. A board that never lost power still holds its
    /// state in RAM, so every persistence check after it would pass without
    /// anything having been persisted. A fault reset is not a power cut
    /// either, and it is a bug of its own (#106).
    ///
    /// `before_ms`, `elapsed` and `after_ms` are what this outcome was
    /// judged from ([`judge_power_cycle`]), quoted in the error.
    pub fn require_restart(
        &self,
        role: &str,
        before_ms: u64,
        elapsed: Duration,
        after_ms: u64,
    ) -> anyhow::Result<()> {
        match self {
            Self::Restarted => Ok(()),
            Self::NeverRestarted => anyhow::bail!(
                "board {role:?}'s uptime went {before_ms}ms -> {after_ms}ms over {elapsed:?} of \
                 wall clock (a board that kept running reads about {}ms; a restart reads under \
                 that by more than {UPTIME_MARGIN:?}): uhubctl reported success but the board \
                 never lost power. The hub port is probably not switchable (uhubctl lists a \
                 switchable hub with `ppps`), so this rig cannot run power-loss tests -- remove \
                 the board's `power` table until it can",
                u128::from(before_ms) + elapsed.as_millis(),
            ),
            Self::FaultReset(reports) => anyhow::bail!(
                "board {role:?} restarted ({before_ms}ms -> {after_ms}ms) but through a fault \
                 reset, not a power cut: its next boot reported\n  {}\nThe hub may have \
                 dropped the port's data lines without cutting VBUS, and the board faulted on \
                 the USB teardown (see #106). This does not show the hub can switch power.",
                reports.join("\n  "),
            ),
        }
    }
}

/// Judge a power cycle from the board's uptime before and after it, the host's
/// wall clock between those two readings, and the board's log ring as read
/// after it.
///
/// `before_ms` must be well clear of [`UPTIME_MARGIN`] for a restart to be
/// told apart from a board that kept running: a restarted board reads at most
/// `elapsed`, and the threshold is `before + elapsed - margin`.
pub fn judge_power_cycle(
    before_ms: u64,
    elapsed: Duration,
    after_ms: u64,
    records_after: &[LogRecord],
) -> PowerCycleOutcome {
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let margin_ms = u64::try_from(UPTIME_MARGIN.as_millis()).unwrap_or(u64::MAX);
    let kept_running_floor = before_ms
        .saturating_add(elapsed_ms)
        .saturating_sub(margin_ms);
    if after_ms >= kept_running_floor {
        return PowerCycleOutcome::NeverRestarted;
    }
    let faults: Vec<String> = records_after
        .iter()
        .filter(|r| r.message.contains(FAULT_REPORT_PHRASE))
        .map(|r| format!("{}: {}", r.target, r.message))
        .collect();
    if faults.is_empty() {
        PowerCycleOutcome::Restarted
    } else {
        PowerCycleOutcome::FaultReset(faults)
    }
}

#[cfg(test)]
mod tests {
    use wayfinder_protos::wayfinder::v1alpha::LogLevel;

    use super::*;

    fn record(seq: u64, target: &str, message: &str) -> LogRecord {
        LogRecord {
            seq,
            uptime_ms: seq * 10,
            level: LogLevel::Error as i32,
            target: target.to_string(),
            message: message.to_string(),
        }
    }

    fn clean_boot() -> Vec<LogRecord> {
        vec![
            record(0, "wayfinder_nrf::node", "booting"),
            record(1, "wayfinder::router", "drop: no route"),
        ]
    }

    const ELAPSED: Duration = Duration::from_secs(12);

    /// A board that kept running reads `before + elapsed`, give or take
    /// request latency and clock drift, and must be reported as never having
    /// restarted, even a little below that line.
    #[test]
    fn a_board_that_kept_running_never_restarted() {
        let before = 4_000;
        for after in [16_000, 16_400, 15_500, 14_100] {
            assert_eq!(
                judge_power_cycle(before, ELAPSED, after, &clean_boot()),
                PowerCycleOutcome::NeverRestarted,
                "after={after}ms"
            );
        }
    }

    /// The bug this replaces: a board that takes longer to boot and enumerate
    /// than it ran before the cut reads a *higher* uptime than `before`, and
    /// is still a restart, because it is far below `before + elapsed`.
    #[test]
    fn a_slow_boot_is_still_a_restart() {
        let before = 4_000;
        let after = 9_000; // booted ~9 s ago, inside a 12 s window
        assert_eq!(
            judge_power_cycle(before, ELAPSED, after, &clean_boot()),
            PowerCycleOutcome::Restarted
        );
    }

    #[test]
    fn a_quick_boot_is_a_restart() {
        assert_eq!(
            judge_power_cycle(4_000, ELAPSED, 1_200, &clean_boot()),
            PowerCycleOutcome::Restarted
        );
    }

    /// A restart whose boot reported a fault from the previous one is a fault
    /// reset, never a power cut, and the report is quoted.
    #[test]
    fn a_restart_reporting_a_fault_is_a_fault_reset() {
        let mut records = clean_boot();
        records.push(record(
            2,
            "wayfinder_nrf::fault",
            "previous boot ended in a hardfault pc=0x00012345 cfsr=0x00000400",
        ));
        records.push(record(
            3,
            "wayfinder_nrf::fault",
            "previous boot ended in a panic detail=out of memory",
        ));
        assert_eq!(
            judge_power_cycle(4_000, ELAPSED, 1_200, &records),
            PowerCycleOutcome::FaultReset(vec![
                "wayfinder_nrf::fault: previous boot ended in a hardfault pc=0x00012345 \
                 cfsr=0x00000400"
                    .to_string(),
                "wayfinder_nrf::fault: previous boot ended in a panic detail=out of memory"
                    .to_string(),
            ])
        );
    }

    /// Not restarting at all is the first thing to report: the fault records
    /// of a board that never restarted describe some older event.
    #[test]
    fn never_restarting_outranks_a_fault_record() {
        let records = vec![record(
            0,
            "wayfinder_nrf::fault",
            "previous boot ended in a panic detail=x",
        )];
        assert_eq!(
            judge_power_cycle(4_000, ELAPSED, 16_000, &records),
            PowerCycleOutcome::NeverRestarted
        );
    }

    #[test]
    fn a_clean_restart_is_required_and_met() {
        assert!(
            PowerCycleOutcome::Restarted
                .require_restart("alpha", 4_000, ELAPSED, 1_200)
                .is_ok()
        );
    }

    /// The vacuous pass this exists for: a board that kept running still
    /// holds everything in RAM. The error names the board, the numbers it was
    /// judged from, and what to check on the hub.
    #[test]
    fn a_board_that_never_restarted_does_not_count() {
        let err = PowerCycleOutcome::NeverRestarted
            .require_restart("alpha", 4_000, ELAPSED, 16_000)
            .unwrap_err()
            .to_string();
        for wanted in ["\"alpha\"", "4000ms -> 16000ms", "never lost power", "ppps"] {
            assert!(err.contains(wanted), "{wanted:?} missing from: {err}");
        }
    }

    /// A fault reset quotes every report the board gave, and says it is not
    /// a power cut.
    #[test]
    fn a_fault_reset_does_not_count_and_is_quoted() {
        let outcome = PowerCycleOutcome::FaultReset(vec![
            "wayfinder_nrf::fault: previous boot ended in a hardfault pc=0x1".to_string(),
            "wayfinder_nrf::fault: previous boot ended in a panic detail=x".to_string(),
        ]);
        let err = outcome
            .require_restart("alpha", 4_000, ELAPSED, 1_200)
            .unwrap_err()
            .to_string();
        for wanted in [
            "\"alpha\"",
            "fault reset",
            "hardfault pc=0x1",
            "panic detail=x",
            "#106",
        ] {
            assert!(err.contains(wanted), "{wanted:?} missing from: {err}");
        }
    }

    /// An uptime reading the board could not have produced without
    /// restarting must not underflow the arithmetic.
    #[test]
    fn a_tiny_before_and_elapsed_do_not_underflow() {
        assert_eq!(
            judge_power_cycle(0, Duration::from_millis(100), 50, &[]),
            PowerCycleOutcome::NeverRestarted
        );
    }
}
