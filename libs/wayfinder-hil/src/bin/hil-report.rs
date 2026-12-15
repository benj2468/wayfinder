//! Turn a rig run's nextest JUnit into its job summary and exit status
//! (design 43 §4.7 steps 1 and 6). The sorting lives in
//! [`wayfinder_hil::report`]; this is argument handling and exit codes.
//!
//! ```text
//! hil-report health <junit.xml>   # step 1: exit 0 healthy, 2 rig unhealthy
//! hil-report run <junit.xml>      # step 6: exit 0 clean, 1 failed, vacuous or recovered
//! ```
//!
//! Both print GitHub-flavoured markdown on stdout for the workflow to append to
//! `$GITHUB_STEP_SUMMARY`. The two exit codes differ so a rig fault can never
//! be read as a test failure, nor the reverse (design 43 goal 4).

use std::process::ExitCode;

use wayfinder_hil::report::Health;
use wayfinder_hil::report::Report;
use wayfinder_hil::report::Verdict;

/// A rig fault: the health step did not pass, so no test ran.
const RIG_UNHEALTHY: u8 = 2;
/// A test failed or flaked, no hardware test ran, or a pass needed the rig
/// to recover a board.
const TESTS_FAILED: u8 = 1;

fn main() -> anyhow::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [step, path] = args.as_slice() else {
        anyhow::bail!("usage: hil-report <health|run> <junit.xml>");
    };
    let junit = std::fs::read_to_string(path);
    match step.as_str() {
        "health" => {
            // A health step that left no readable report proved nothing about
            // the boards, and is still the rig's fault rather than a test's.
            let health = match junit
                .map_err(anyhow::Error::from)
                .and_then(|xml| Report::from_junit(&xml).map_err(anyhow::Error::from))
            {
                Ok(report) => report.health(),
                Err(e) => Health::Unhealthy {
                    reason: format!("no readable report at {path}: {e:#}"),
                },
            };
            print!("{}", health.to_markdown());
            Ok(match health {
                Health::Healthy { .. } => ExitCode::SUCCESS,
                Health::Unhealthy { .. } => ExitCode::from(RIG_UNHEALTHY),
            })
        }
        "run" => {
            let report = Report::from_junit(&junit?)?;
            print!("{}", report.to_markdown());
            Ok(match report.verdict() {
                Verdict::Clean => ExitCode::SUCCESS,
                Verdict::Failed | Verdict::Vacuous | Verdict::Recovered => {
                    ExitCode::from(TESTS_FAILED)
                }
            })
        }
        other => anyhow::bail!("unknown step {other:?}: expected `health` or `run`"),
    }
}
