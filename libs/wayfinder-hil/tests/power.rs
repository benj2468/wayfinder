//! Switched power (design 43 §4.5): the harness cutting a board's power
//! through its hub port, rather than resetting it through a probe.

use std::time::Duration;
use std::time::Instant;

use wayfinder_hil::Diagnostics;
use wayfinder_hil::Node;
use wayfinder_hil::PowerCycleOutcome;
use wayfinder_hil::Rig;
use wayfinder_hil::diagnostics::DUMP_LOG_RECORDS;
use wayfinder_hil::power::UPTIME_MARGIN;
use wayfinder_hil::power::judge_power_cycle;

/// How long the board runs before the cut.
///
/// Only so its uptime is clear of [`UPTIME_MARGIN`]: a restarted board reads
/// at most the wall-clock time since the cut, so a board that had run for less
/// than the margin could not be told apart from one that kept running. It no
/// longer has to outlast the board's boot, because the check is against the
/// elapsed wall clock, not against `before`.
const SETTLE: Duration = Duration::from_secs(4);

/// **A power cycle restarts the board, and not through a fault**, which is
/// the one thing every later power-loss test assumes.
///
/// What this shows is that the board restarted and its next boot reported no
/// fault from the one before. Two ways to get that wrong are ruled out:
///
/// - **A hub that only says it switched.** `uhubctl` exits 0 on a hub whose
///   ports do not really switch power (no `ppps`) while the board keeps
///   running. So success is judged by the board's own uptime, against what a
///   board that kept running would read (`before` plus the wall clock between
///   the two readings), never by uhubctl's exit status — and never against
///   `before` alone, which would call a slow boot a hub that cannot switch.
/// - **A fault reset.** A hub that drops the data lines but not VBUS can make
///   the board fault on USB teardown, and its panic/HardFault handlers reboot
///   through `SYSRESETREQ`, which sends uptime backwards too. That boot logs
///   `previous boot ended in a …`, which a real power-on cannot (the record is
///   in `.uninit` RAM), so the ring is read and such a record fails the test.
///
/// It is not a positive proof of a power-on: that needs the board to report
/// `RESETREAS`, which it does not yet.
///
/// Runs on the **dongle** because it is the board the rack has and the one
/// part that cannot be reset any other way. Skips, naming `power`, while the
/// inventory gives it no `power` table.
#[tokio::test]
#[ignore = "needs hardware: a board playing the role \"dongle\" with a `power` table"]
async fn a_power_cycle_restarts_the_board() -> anyhow::Result<()> {
    let Some(board) = Rig::load()?.powered("dongle") else {
        return Ok(());
    };

    let (before, since_before) = {
        let mut node = Node::attach(&board).await?;
        tokio::time::sleep(SETTLE).await;
        let before = node.alarms().await?.now_ms;
        (before, Instant::now())
        // Dropped here: the port is about to disappear under it.
    };

    let mut node = board.power_cycle().await?;
    let after = node.alarms().await?.now_ms;
    let elapsed = since_before.elapsed();
    // Read straight away: the fault report is logged once, early in the boot,
    // and only the ring holds it. A ring that cannot be read fails the test
    // rather than passing it, since a fault reset could not then be ruled out.
    let records = node.logs(0, DUMP_LOG_RECORDS).await?.records;

    match judge_power_cycle(before, elapsed, after, &records) {
        PowerCycleOutcome::Restarted => Ok(()),
        PowerCycleOutcome::NeverRestarted => anyhow::bail!(
            "board {:?}'s uptime went {before}ms -> {after}ms over {elapsed:?} of wall clock \
             (a board that kept running reads about {}ms; a restart reads under that by more \
             than {UPTIME_MARGIN:?}): uhubctl reported success but the board never lost power. \
             The hub port is probably not switchable (uhubctl lists a switchable hub with \
             `ppps`), so this rig cannot run power-loss tests -- remove the board's `power` \
             table until it can",
            board.role(),
            u128::from(before) + elapsed.as_millis(),
        ),
        PowerCycleOutcome::FaultReset(reports) => {
            let dump = Diagnostics::collect(&mut node).await;
            anyhow::bail!(
                "board {:?} restarted ({before}ms -> {after}ms) but through a fault reset, not a \
                 power cut: its next boot reported\n  {}\nThe hub may have dropped the port's \
                 data lines without cutting VBUS, and the board faulted on the USB teardown \
                 (see #106). This does not show the hub can switch power.\n{dump}",
                board.role(),
                reports.join("\n  "),
            )
        }
    }
}
