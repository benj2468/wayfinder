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

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use clap::Subcommand;
use clap::error::ErrorKind;

use wayfinder_hil::report::Health;
use wayfinder_hil::report::Report;
use wayfinder_hil::report::Verdict;

/// A rig fault: the health step did not pass, so no test ran.
const RIG_UNHEALTHY: u8 = 2;
/// A test failed or flaked, no hardware test ran, or a pass needed the rig
/// to recover a board.
const TESTS_FAILED: u8 = 1;

/// The command line. Parsed with [`parse`], never `Cli::parse`: clap's own
/// usage-error exit is 2, which this binary reserves for an unhealthy rig.
#[derive(Debug, Parser)]
#[command(
    name = "hil-report",
    about = "Turn a rig run's nextest JUnit into its job summary and exit status.",
    subcommand_required = true,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    step: Step,
}

#[derive(Debug, PartialEq, Eq, Subcommand)]
enum Step {
    /// Step 1: exit 0 if the rig is healthy, 2 if not.
    Health {
        /// nextest's JUnit for the health step.
        junit: PathBuf,
    },
    /// Step 6: exit 0 if clean, 1 if a test failed, flaked, recovered or
    /// none ran.
    Run {
        /// nextest's JUnit for the run step.
        junit: PathBuf,
    },
}

/// What a command line that names no step does instead.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// `--help`: the text on stdout, exit 0.
    Help(String),
    /// A usage error: on stderr, exit 1, as it always has been.
    Usage(String),
}

impl Refusal {
    /// Print it where it belongs, and return its exit status.
    fn emit(self) -> ExitCode {
        match self {
            Refusal::Help(text) => {
                print!("{text}");
                ExitCode::SUCCESS
            }
            Refusal::Usage(text) => {
                eprint!("{text}");
                ExitCode::FAILURE
            }
        }
    }
}

/// Parse `argv` (program name first) into the step to report, or the
/// [`Refusal`] that replaces it.
fn parse<I, T>(argv: I) -> Result<Step, Refusal>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(argv) {
        Ok(cli) => Ok(cli.step),
        Err(e) => {
            let text = e.render().to_string();
            Err(match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => Refusal::Help(text),
                _ => Refusal::Usage(text),
            })
        }
    }
}

fn main() -> anyhow::Result<ExitCode> {
    let step = match parse(std::env::args_os()) {
        Ok(step) => step,
        Err(refusal) => return Ok(refusal.emit()),
    };
    match step {
        Step::Health { junit: path } => {
            let junit = std::fs::read_to_string(&path);
            // A health step that left no readable report proved nothing about
            // the boards, and is still the rig's fault rather than a test's.
            let health = match junit
                .map_err(anyhow::Error::from)
                .and_then(|xml| Report::from_junit(&xml).map_err(anyhow::Error::from))
            {
                Ok(report) => report.health(),
                Err(e) => Health::Unhealthy {
                    reason: format!("no readable report at {}: {e:#}", path.display()),
                },
            };
            print!("{}", health.to_markdown());
            Ok(match health {
                Health::Healthy { .. } => ExitCode::SUCCESS,
                Health::Unhealthy { .. } => ExitCode::from(RIG_UNHEALTHY),
            })
        }
        Step::Run { junit: path } => {
            let report = Report::from_junit(&std::fs::read_to_string(path)?)?;
            print!("{}", report.to_markdown());
            Ok(match report.verdict() {
                Verdict::Clean => ExitCode::SUCCESS,
                Verdict::Failed | Verdict::Vacuous | Verdict::Recovered => {
                    ExitCode::from(TESTS_FAILED)
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(args: &[&str]) -> Result<Step, Refusal> {
        parse(std::iter::once("hil-report").chain(args.iter().copied()))
    }

    fn usage(args: &[&str]) -> String {
        match report(args) {
            Err(Refusal::Usage(text)) => text,
            other => panic!("{args:?}: expected a usage error, got {other:?}"),
        }
    }

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn each_step_takes_its_junit() {
        assert_eq!(
            report(&["health", "health.xml"]),
            Ok(Step::Health {
                junit: "health.xml".into()
            })
        );
        assert_eq!(
            report(&["run", "junit.xml"]),
            Ok(Step::Run {
                junit: "junit.xml".into()
            })
        );
    }

    #[test]
    fn a_bad_command_line_is_a_usage_error_never_a_rig_fault() {
        // Exit 2 means an unhealthy rig to the job; clap's own usage exit
        // would read as one.
        assert!(usage(&[]).contains("health"));
        assert!(usage(&["bogus", "junit.xml"]).contains("bogus"));
        assert!(usage(&["health"]).to_lowercase().contains("junit"));
        assert!(usage(&["run", "a.xml", "b.xml"]).contains("b.xml"));
        assert!(usage(&["run", "--bogus", "a.xml"]).contains("--bogus"));
    }

    #[test]
    fn help_exits_clean() {
        for args in [&["--help"][..], &["health", "--help"], &["run", "-h"]] {
            match report(args) {
                Err(Refusal::Help(text)) => assert!(text.contains("Usage"), "{text}"),
                other => panic!("{args:?}: expected help, got {other:?}"),
            }
        }
    }

    #[test]
    fn refusals_keep_their_exit_codes() {
        assert_eq!(Refusal::Help(String::new()).emit(), ExitCode::SUCCESS);
        assert_eq!(Refusal::Usage(String::new()).emit(), ExitCode::FAILURE);
    }
}
