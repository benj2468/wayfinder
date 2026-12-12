//! Flash every inventoried board with the run's firmware before the tests
//! (design 43 §4.7 step 3). The decisions live in [`wayfinder_hil::flash`];
//! this runs the plan against the probes and reports.
//!
//! ```text
//! WAYFINDER_HIL_FIRMWARE=<dir> hil-flash
//! ```
//!
//! Reads the inventory as the tests do (`WAYFINDER_HIL_CONFIG`), writes each
//! probed board's images from `<dir>`, and waits for the board to answer its
//! management port if its firmware serves one ([`flash::boot_evidence`]; the
//! WL55's does not, so its reset and boot check are the only evidence). Prints the job summary's flash section as markdown on
//! stdout and exits with `hil-report`'s codes: 0 clean, 1 a flashed board
//! never answered (the firmware's fault), 2 a board could not be flashed or
//! the plan could not be made (the rig's or the job's).

use std::process::ExitCode;

use wayfinder_hil::Board;
use wayfinder_hil::Inventory;
use wayfinder_hil::Node;
use wayfinder_hil::firmware::FIRMWARE_DIR_ENV;
use wayfinder_hil::flash;
use wayfinder_hil::flash::AfterWrite;
use wayfinder_hil::flash::Outcome;
use wayfinder_hil::flash::Step;
use wayfinder_hil::flash::Summary;
use wayfinder_hil::flash::Verdict;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let plan = Inventory::load()
        .map_err(anyhow::Error::from)
        .and_then(|inventory| {
            let steps = flash::plan(&inventory, std::env::var_os(FIRMWARE_DIR_ENV).as_deref())?;
            Ok((inventory, steps))
        });
    let (inventory, steps) = match plan {
        Ok(planned) => planned,
        Err(e) => {
            // Nothing was flashed, so nothing about the firmware was learned.
            println!("### Flash: rig fault, no plan\n\n{e:#}");
            return ExitCode::from(Verdict::RigFault.exit_code());
        }
    };

    let mut outcomes = Vec::with_capacity(steps.len());
    for step in steps {
        outcomes.push(match step {
            Step::Skip { role, reason, .. } => Outcome::Skipped { role, reason },
            Step::Flash {
                role,
                images,
                evidence,
                ..
            } => {
                // The plan names only inventoried boards, so this cannot miss;
                // were it to, the board was not flashed, which is the rig's
                // fault rather than the firmware's.
                let board = match inventory.board(&role) {
                    Ok(spec) => Board::new(spec.clone()),
                    Err(missing) => {
                        outcomes.push(Outcome::FlashFailed {
                            role,
                            error: missing.to_string(),
                        });
                        continue;
                    }
                };
                eprintln!("hil-flash: {role}: writing {} image(s)", images.len());
                match board.flash_all(&images) {
                    Err(e) => Outcome::FlashFailed {
                        role,
                        error: format!("{e:#}"),
                    },
                    Ok(()) => match flash::after_write(role, images, evidence) {
                        AfterWrite::Done(outcome) => outcome,
                        AfterWrite::Attach { role, images } => match reported_build(&board).await {
                            Ok(build) => Outcome::Flashed {
                                role,
                                images,
                                build,
                            },
                            Err(e) => Outcome::NoAnswer {
                                role,
                                images,
                                error: format!("{e:#}"),
                            },
                        },
                    },
                }
            }
        });
    }

    let summary = Summary { outcomes };
    print!("{}", summary.to_markdown());
    ExitCode::from(summary.verdict().exit_code())
}

/// Attach to a freshly flashed board and say what build it reports. Answering
/// at all is the proof it booted; whether the build is the run's own is the
/// build-identity test's to judge, against the archive's version.
async fn reported_build(board: &Board) -> anyhow::Result<String> {
    let mut node = Node::attach(board).await?;
    let info = node.node_info().await?;
    Ok(match info.build_info {
        Some(build) => format!("`{}` ({})", build.version, build.commit),
        None => "no build at all".to_owned(),
    })
}
