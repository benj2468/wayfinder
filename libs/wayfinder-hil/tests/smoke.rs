//! The rig itself: does every node the inventory names actually answer?
//!
//! Run this first when `just hil` reports something strange. It separates "the
//! rig is misconfigured" from "the firmware is wrong", which are otherwise the
//! same red.

use wayfinder_hil::Node;
use wayfinder_hil::Rig;
use wayfinder_hil::provenance;
use wayfinder_hil::provenance::Identity;
use wayfinder_hil::report;
use wayfinder_hil::usb;

/// Every board in the inventory enumerates, opens, and answers `GetNodeInfo`,
/// and every `[[host]]` accepts the rig's TLS attach and answers it too.
///
/// This is the workflow's rig-health step (design 43 §4.7 step 1), so it covers
/// every node a test may attach, hosts included: a host left out here would
/// pass the health step down and then fail as whichever test reached it first,
/// a rig fault reported as a test failure. The name predates `[[host]]` and is
/// kept because the workflow selects this test by it.
///
/// A board whose firmware serves no management API (a WL55 relay, see
/// `BoardKind::has_management_port`) is checked only for being on the hub.
/// That is the whole of health's question for it, so it prints
/// `report::unmanaged_board_on_hub` and passes: a `SKIP:` line would make
/// `Report::health` call the rig unhealthy on every job with such a board.
///
/// Skips cleanly — and says so — on a machine with no inventory, which is the
/// ordinary state of a developer laptop.
#[tokio::test]
#[ignore = "needs hardware: whatever the inventory names"]
async fn every_inventoried_board_answers() -> anyhow::Result<()> {
    let rig = Rig::load()?;
    let roles = rig.node_roles();
    let unmanaged = rig.unmanaged_boards();
    if roles.is_empty() && unmanaged.is_empty() {
        eprintln!("SKIP: the HIL inventory names no boards and no hosts");
        return Ok(());
    }

    // A board with no management API cannot answer anything, so health asks
    // only whether it is on the hub, and says so by name rather than passing
    // over it in silence.
    if !unmanaged.is_empty() {
        let devices = usb::enumerate()?;
        for board in unmanaged {
            let role = board.role();
            let kind = board.spec().kind.name();
            usb::match_device(&devices, &board.spec().usb)
                .map_err(|e| anyhow::anyhow!("board {role:?} ({kind}) is not on the hub: {e}"))?;
            eprintln!("{}", report::unmanaged_board_on_hub(role, kind));
        }
    }

    for role in roles {
        rig.attach(&role)
            .await
            .map_err(|e| e.context(format!("node {role:?}")))?
            .ok_or_else(|| anyhow::anyhow!("node {role:?} is inventoried but not attachable"))?
            .report()
            .await;
    }
    Ok(())
}

/// Every board is running firmware built from *this* commit, and both sides are
/// a committed tree so that comparison means something.
///
/// The question #61 exists for, asked the only way it can be answered:
/// over the management API. Before this, "does the board carry fix X?" was
/// settled by the mtime of a `.hex` file and a question to whoever last flashed
/// it — which on a board flashed weeks ago by someone else is not even a guess.
///
/// **What this can and cannot prove**, because the difference decides whether a
/// green run means anything:
///
/// - It catches a board flashed from a different *commit*. That is the case it
///   exists for, and `just hil` does *not* flash (only `just hil-fresh` does, and
///   otherwise a board is flashed by `cargo run --release` from its own
///   directory), so running the suite against stale firmware is easy to do by
///   accident.
/// - It **cannot** distinguish two different dirty builds of the same commit:
///   `git describe --dirty` yields the identical string for every edit of a
///   commit, so fifty edits later a board still compares byte-equal. Since a
///   bench flash is normally from a modified tree, that blind spot would be the
///   common case — hence `provenance::check` refuses it rather than passing.
/// - A mismatch is *usually* the finding rather than a flake, but not always:
///   the dirty marker can lag a build on either side (see `build.rs`'s
///   `watch_git_state`), so the same tree can disagree with itself. Requiring
///   both sides clean removes that ambiguity too.
///
/// A board with no management API has no build to read, so it is a `SKIP:`
/// line naming it rather than a silent pass. That line makes the whole test
/// report as *skipped* whenever the inventory holds such a board, on purpose:
/// the claim "every board runs this build" was not verified for it. Every
/// other board is still compared, and a mismatch on any of them still fails
/// the test, so the skip hides no finding.
#[tokio::test]
#[ignore = "needs hardware: whatever the inventory names"]
async fn every_board_runs_the_build_in_this_tree() -> anyhow::Result<()> {
    let rig = Rig::load()?;
    let boards = rig.boards();
    if boards.is_empty() {
        eprintln!("SKIP: the HIL inventory names no boards");
        return Ok(());
    }

    for board in boards {
        let role = board.role();
        let kind = board.spec().kind;
        if !kind.has_management_port() {
            // Its build is unreadable, not unchecked-and-fine: a skip.
            eprintln!(
                "SKIP: board {role:?} is a {}, which serves no management API to report its build over",
                kind.name()
            );
            continue;
        }
        let mut node = Node::attach(&board)
            .await
            .map_err(|e| e.context(format!("board {role:?}")))?;
        let info = node.node_info().await?;
        // "Reinstall" for a board means reflash it: `just flash-<board>`, or
        // `hil flash` on the rig.
        provenance::check(role, info.build_info.as_ref(), &Identity::THIS_TREE)?;
    }
    Ok(())
}

/// Every `[[host]]` runs `wayfinder-tap` built from *this* commit (design 43
/// §5 test 6): the static binary on the board it was built for, answering
/// `GetNodeInfo` over the rig's TLS attach.
///
/// The same rule as [`every_board_runs_the_build_in_this_tree`], read over the
/// wire for the same reason (root `CLAUDE.md`: to learn what a node holds, ask
/// the node). Both sides of the comparison come from the same flake
/// revision when the rig is used as designed: the archive and
/// `.#wayfinder-tap-static` are stamped with it, so they compare equal exactly
/// when the deployed binary is this commit's. That the static binary names a
/// build at all, rather than `unknown`, is the flake's `static-identity`
/// check; this test is what shows the binary on the host is that one.
///
/// Kept apart from the board test so each joins the rig's default run when
/// its own install step exists: the board test already has, since `hil flash`
/// runs in the job; this one waits for the deploy step of design 43 §4.6.
///
/// Skips, saying so, when the inventory names no host.
#[tokio::test]
#[ignore = "needs hardware: a [[host]] in the inventory"]
async fn every_host_runs_the_build_in_this_tree() -> anyhow::Result<()> {
    let rig = Rig::load()?;
    let hosts = rig.inventory().hosts();
    if hosts.is_empty() {
        eprintln!("SKIP: the HIL inventory names no hosts");
        return Ok(());
    }

    for host in hosts {
        let role = &host.role;
        let mut node = Node::attach_host(host)
            .await
            .map_err(|e| e.context(format!("host {role:?}")))?;
        let info = node.node_info().await?;
        // "Reinstall" for a host means redeploy `.#wayfinder-tap-static` to
        // its `deploy` target and restart the service.
        provenance::check(role, info.build_info.as_ref(), &Identity::THIS_TREE)?;
    }
    Ok(())
}
