//! Switched power (design 43 §4.5): the harness cutting a board's power
//! through its hub port, rather than resetting it through a probe.

use std::time::Duration;

use wayfinder_hil::Node;
use wayfinder_hil::Rig;

/// How long the board runs before the cut, so its uptime is well clear of
/// what it reads again just after booting.
const SETTLE: Duration = Duration::from_secs(5);

/// **A power cycle restarts the board**, which is the one thing every later
/// power-loss test assumes.
///
/// Not vacuous on a hub that only *says* it switched: a hub whose ports do not
/// really switch power (no `ppps`) lets `uhubctl` exit 0 while the board keeps
/// running, so success is judged by the board's own uptime going backwards,
/// never by uhubctl's exit status.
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

    let before = {
        let mut node = Node::attach(&board).await?;
        tokio::time::sleep(SETTLE).await;
        node.alarms().await?.now_ms
        // Dropped here: the port is about to disappear under it.
    };

    let mut node = board.power_cycle().await?;
    let after = node.alarms().await?.now_ms;
    anyhow::ensure!(
        after < before,
        "board {:?}'s uptime went {before}ms -> {after}ms across a power cycle: uhubctl \
         reported success but the board never lost power. The hub port is probably not \
         switchable (uhubctl lists a switchable hub with `ppps`), so this rig cannot run \
         power-loss tests -- remove the board's `power` table until it can",
        board.role(),
    );
    Ok(())
}
