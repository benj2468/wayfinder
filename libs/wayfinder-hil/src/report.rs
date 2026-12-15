//! What a rig run reports: design 43 §4.7's steps 1 and 6, read from nextest's
//! JUnit.
//!
//! nextest knows two outcomes a hardware test can end in and the rig needs
//! four. A test that finds no board for its role prints `SKIP: <reason>` and
//! returns `Ok(())` (see [`crate::rig`]), so nextest counts it as a **pass**;
//! and a test that fails and then passes on a retry is, to nextest's exit code,
//! a pass as well. Reported that way, a rig where someone renamed a role in
//! `hil.toml` tests nothing and looks exactly like a green run, and a board
//! that drops off the bus every other night looks healthy (design 21 §6.4).
//! So this module reads the JUnit nextest writes and sorts every test into
//! [`Outcome::Passed`], [`Outcome::Failed`], [`Outcome::Skipped`] (with the
//! reason the test printed) or [`Outcome::Flaky`], and decides the run's
//! verdict from those rather than from nextest's exit code.
//!
//! Rig health is a separate verdict ([`Health`]) on a separate report, because
//! a rig fault is not a test failure (design 43 goal 4): the workflow runs
//! `every_inventoried_board_answers` on its own first, and a rig that fails it
//! never gets as far as running the tests.
//!
//! The JUnit must come from a profile with `store-success-output = true`
//! (`.config/nextest.toml`'s `hil` profile). Without it nextest drops a
//! passing test's output, the `SKIP:` line with it, and every skip reads as a
//! pass. [`Report::from_junit`] cannot tell that apart from a run where nothing
//! skipped, so the profile is part of the contract.

use std::fmt::Write as _;

pub use crate::recovery::RECOVERED_PREFIX;

/// The line prefix a hardware test prints when it skips, as [`crate::rig`]
/// and the tests that skip by hand write it.
pub const SKIP_PREFIX: &str = "SKIP: ";

/// The test whose result is the rig's health (design 43 §4.7 step 1).
pub const HEALTH_TEST: &str = "every_inventoried_board_answers";

/// The line [`HEALTH_TEST`] prints for a board whose firmware serves no
/// management API, once it has found the board's serial on the hub.
///
/// Deliberately not a [`SKIP_PREFIX`] line. For such a board "is it on the
/// hub" is the whole of what health can ask, so the check is complete, not
/// skipped; and [`Report::health`] counts any skip of the health test as
/// unhealthy, so a `SKIP:` here would fail every job whose inventory holds one.
pub fn unmanaged_board_on_hub(role: &str, kind: &str) -> String {
    format!(
        "board {role:?} enumerates; a {kind} serves no management API, so being on the hub is all health checks of it"
    )
}

/// How one test ended, as the rig reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Passed on its first try and printed no `SKIP:` line.
    Passed,
    /// Failed on every try nextest gave it.
    Failed {
        /// nextest's one-line summary of the last failure (usually the panic
        /// location).
        message: String,
    },
    /// Passed, but only because the state it exercises could not be reached.
    Skipped {
        /// Every `SKIP:` line the test printed, prefix removed, joined by
        /// `"; "`.
        reason: String,
    },
    /// Failed at least once and then passed on a retry. Not a pass (design 43
    /// §4.7 step 5).
    Flaky {
        /// How many tries failed before the one that passed.
        failed_tries: usize,
        /// nextest's one-line summary of the first failure.
        first_message: String,
    },
}

/// One test's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestResult {
    /// nextest's JUnit `classname`: the crate for a library's unit tests
    /// (`wayfinder-hil`), `<crate>::<binary>` for an integration test binary
    /// (`wayfinder-hil::smoke`).
    pub binary: String,
    /// The test's path within its binary.
    pub name: String,
    /// How it ended.
    pub outcome: Outcome,
    /// Every recovery the rig made for this test (design 43 §4.7 step 5): a
    /// board power-cycled before a retry, or the rig's USB host reset on any
    /// try. Each [`RECOVERED_PREFIX`] line any of its tries printed, prefix
    /// removed. Empty when nothing was recovered.
    pub recovered: Vec<String>,
}

impl TestResult {
    /// Whether this test drives hardware: it lives in an integration test
    /// binary rather than a library's unit tests. Every hardware test is in
    /// `libs/wayfinder-hil/tests/`, and the library's own unit tests are host
    /// tests that run in CI as well, so they cannot make a rig run count as
    /// having tested something.
    pub fn on_hardware(&self) -> bool {
        self.binary.contains("::")
    }

    /// The summary's clause naming every recovery the rig made for this test
    /// (a power-cycle or a USB host reset), or nothing if there was none.
    fn recovery_note(&self) -> String {
        if self.recovered.is_empty() {
            return String::new();
        }
        format!("; recovered: {}", one_line(&self.recovered.join("; ")))
    }

    /// `` `binary` `name` ``, how the summary names a test.
    fn label(&self) -> String {
        format!("`{}` `{}`", self.binary, self.name)
    }
}

/// A rig run's verdict on its tests, separate from the rig's [`Health`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every test passed or skipped, none was flaky, and at least one
    /// hardware test passed without skipping.
    Clean,
    /// At least one test failed or was flaky.
    Failed,
    /// Nothing failed, but no hardware test passed without skipping: the run
    /// exercised no board, which must not read as green.
    Vacuous,
    /// Nothing failed, but a test got where it did only after the rig
    /// recovered a board: a USB host reset, which may run on any try. Not
    /// clean, because a firmware that wedges its own USB stack drops off the
    /// bus as the rig's wedged host makes a board do, and the reset revives
    /// both. Not a failure either: the summary names each recovery, for a
    /// reader to judge.
    Recovered,
}

/// The rig's health, read from a run of [`HEALTH_TEST`] alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// Every inventoried board answered.
    Healthy {
        /// Each recovery the rig made to get there (a USB host reset), as
        /// [`TestResult::recovered`] lists them. Empty on a rig that needed
        /// none, which is the only kind that reads as plainly healthy.
        recovered: Vec<String>,
    },
    /// The rig cannot be trusted to run tests, and why.
    Unhealthy {
        /// What the health test reported, or that it did not run.
        reason: String,
    },
}

/// Why a JUnit report could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// The file is not well-formed XML.
    #[error("the JUnit report is not XML: {0}")]
    Xml(#[from] roxmltree::Error),
    /// A `<testcase>` has no `name` or `classname`.
    #[error("a JUnit <testcase> has no {0} attribute")]
    MissingAttribute(&'static str),
}

/// Every test in one nextest JUnit report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// In the order the report lists them.
    pub results: Vec<TestResult>,
}

impl Report {
    /// Read nextest's JUnit output.
    pub fn from_junit(xml: &str) -> Result<Self, ReportError> {
        let doc = roxmltree::Document::parse(xml)?;
        let results = doc
            .descendants()
            .filter(|n| n.has_tag_name("testcase"))
            .map(test_result)
            .collect::<Result<_, _>>()?;
        Ok(Self { results })
    }

    /// The run's verdict. See [`Verdict`].
    pub fn verdict(&self) -> Verdict {
        let failed = self
            .results
            .iter()
            .any(|r| matches!(r.outcome, Outcome::Failed { .. } | Outcome::Flaky { .. }));
        let exercised = self
            .results
            .iter()
            .any(|r| r.on_hardware() && r.outcome == Outcome::Passed);
        // A failure or a flake already carries any recovery its retry made.
        let recovered = self.results.iter().any(|r| !r.recovered.is_empty());
        match (failed, recovered, exercised) {
            (true, _, _) => Verdict::Failed,
            (false, true, _) => Verdict::Recovered,
            (false, false, false) => Verdict::Vacuous,
            (false, false, true) => Verdict::Clean,
        }
    }

    /// The rig's health, read from a report of the health step's run.
    ///
    /// Healthy only if [`HEALTH_TEST`] is in the report and passed without
    /// skipping: a skip means the rig has no inventory to check, and a report
    /// without the test means the step did not run it, and either way nothing
    /// says the boards answer.
    pub fn health(&self) -> Health {
        let Some(check) = self.results.iter().find(|r| r.name == HEALTH_TEST) else {
            return Health::Unhealthy {
                reason: format!("the health step's report has no `{HEALTH_TEST}` result"),
            };
        };
        let reason = match &check.outcome {
            Outcome::Passed => {
                return Health::Healthy {
                    recovered: check.recovered.clone(),
                };
            }
            Outcome::Failed { message } => message.clone(),
            Outcome::Skipped { reason } => format!("it skipped: {reason}"),
            Outcome::Flaky {
                failed_tries,
                first_message,
            } => {
                format!("it passed only after {failed_tries} failed tries, first: {first_message}")
            }
        };
        Health::Unhealthy {
            reason: format!("{reason}{}", check.recovery_note()),
        }
    }

    /// The job summary for the test run, in GitHub-flavoured markdown.
    pub fn to_markdown(&self) -> String {
        let of = |pick: fn(&Outcome) -> bool| -> Vec<&TestResult> {
            self.results.iter().filter(|r| pick(&r.outcome)).collect()
        };
        let passed = of(|o| matches!(o, Outcome::Passed));
        let failed = of(|o| matches!(o, Outcome::Failed { .. }));
        let skipped = of(|o| matches!(o, Outcome::Skipped { .. }));
        let flaky = of(|o| matches!(o, Outcome::Flaky { .. }));
        let hardware_passed = passed.iter().filter(|r| r.on_hardware()).count();

        let counts = format!(
            "{} passed ({hardware_passed} on hardware), {} failed, {} flaky, {} skipped",
            passed.len(),
            failed.len(),
            flaky.len(),
            skipped.len(),
        );
        let mut md = String::new();
        let headline = match self.verdict() {
            Verdict::Clean => "passed",
            Verdict::Failed => "failed",
            Verdict::Vacuous => "no hardware test ran",
            Verdict::Recovered => "passed only after the rig recovered a board",
        };
        // Writing to a `String` cannot fail.
        let _ = writeln!(md, "## HIL: {headline}\n\n{counts}");

        if !failed.is_empty() {
            let _ = writeln!(md, "\n### Failed\n");
            for r in &failed {
                if let Outcome::Failed { message } = &r.outcome {
                    let _ = writeln!(
                        md,
                        "- {}: {}{}",
                        r.label(),
                        one_line(message),
                        r.recovery_note()
                    );
                }
            }
        }
        if !flaky.is_empty() {
            let _ = writeln!(md, "\n### Flaky: passed only on a retry\n");
            for r in &flaky {
                if let Outcome::Flaky {
                    failed_tries,
                    first_message,
                } = &r.outcome
                {
                    let _ = writeln!(
                        md,
                        "- {}: failed {failed_tries} time(s) before passing; first failure: {}{}",
                        r.label(),
                        one_line(first_message),
                        r.recovery_note()
                    );
                }
            }
        }
        if !skipped.is_empty() {
            let _ = writeln!(md, "\n### Skipped\n");
            for r in &skipped {
                if let Outcome::Skipped { reason } = &r.outcome {
                    let _ = writeln!(
                        md,
                        "- {}: {}{}",
                        r.label(),
                        one_line(reason),
                        r.recovery_note()
                    );
                }
            }
        }
        let on_hardware: Vec<_> = passed.iter().filter(|r| r.on_hardware()).collect();
        if !on_hardware.is_empty() {
            let _ = writeln!(md, "\n### Passed on hardware\n");
            // A pass can carry a recovery too: a USB host reset may run on a
            // first try (`crate::recovery::HostReset`), and leaves the run
            // `Verdict::Recovered`, so say which test needed it.
            for r in on_hardware {
                let _ = writeln!(md, "- {}{}", r.label(), r.recovery_note());
            }
        }
        md
    }
}

impl Health {
    /// The job summary for the health step, in GitHub-flavoured markdown.
    /// An unhealthy rig gets its own heading, never the test run's.
    pub fn to_markdown(&self) -> String {
        match self {
            Health::Healthy { recovered } if recovered.is_empty() => {
                "## HIL: rig healthy\n\nEvery inventoried board answered.\n".into()
            }
            Health::Healthy { recovered } => format!(
                "## HIL: rig healthy\n\nEvery inventoried board answered, after the rig \
                 recovered: {}\n",
                one_line(&recovered.join("; "))
            ),
            Health::Unhealthy { reason } => format!(
                "## HIL: rig unhealthy, no test ran\n\n\
                 `{HEALTH_TEST}` did not pass, so the rig was not trusted to run tests. \
                 This is a rig fault, not a test failure.\n\n{}\n",
                one_line(reason)
            ),
        }
    }
}

/// One `<testcase>`'s result.
fn test_result(case: roxmltree::Node<'_, '_>) -> Result<TestResult, ReportError> {
    let binary = case
        .attribute("classname")
        .ok_or(ReportError::MissingAttribute("classname"))?;
    let name = case
        .attribute("name")
        .ok_or(ReportError::MissingAttribute("name"))?;
    let children = || case.children().filter(roxmltree::Node::is_element);
    let message =
        |n: roxmltree::Node<'_, '_>| n.attribute("message").unwrap_or_default().to_owned();

    let failure = children().find(|n| n.has_tag_name("failure") || n.has_tag_name("error"));
    let flakes: Vec<_> = children()
        .filter(|n| n.has_tag_name("flakyFailure"))
        .collect();
    let outcome = if let Some(failure) = failure {
        Outcome::Failed {
            message: message(failure),
        }
    } else if let Some(first) = flakes.first() {
        Outcome::Flaky {
            failed_tries: flakes.len(),
            first_message: message(*first),
        }
    } else {
        // Only the final try's own output: a retry's sits inside its
        // `flakyFailure`, and a flake has been handled above anyway.
        let skips: Vec<&str> = children()
            .filter(|n| n.has_tag_name("system-out") || n.has_tag_name("system-err"))
            .filter_map(|n| n.text())
            .flat_map(str::lines)
            .filter_map(|l| l.strip_prefix(SKIP_PREFIX))
            .collect();
        if skips.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Skipped {
                reason: skips.join("; "),
            }
        }
    };
    // Every try's output, not only the case's own: a failed test's retry
    // prints inside its `<rerunFailure>`, a flake's first try inside its
    // `<flakyFailure>`, and a recovery can happen on any try.
    let recovered = case
        .descendants()
        .filter(|n| n.has_tag_name("system-out") || n.has_tag_name("system-err"))
        .filter_map(|n| n.text())
        .flat_map(str::lines)
        .filter_map(|l| l.strip_prefix(RECOVERED_PREFIX))
        .map(str::to_owned)
        .collect();
    Ok(TestResult {
        binary: binary.to_owned(),
        name: name.to_owned(),
        outcome,
        recovered,
    })
}

/// `text` on one markdown list line: a panic message spans several.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real `--profile hil` run with no `hil.toml`, trimmed to three tests:
    /// one library unit test and the two smoke tests, both of which skip.
    const NO_BOARDS: &str = include_str!("../fixtures/junit/no-boards.xml");
    /// A real nextest run with `retries = 1`, renamed onto harness test
    /// names: one pass, one pass on retry, one failure on both tries.
    const RETRIES: &str = include_str!("../fixtures/junit/retries.xml");
    /// A real nextest run with `retries = 1` whose retries print the line a
    /// recovery prints: one flake recovered by a power-cycle, one failure
    /// recovered and still failing, one pass.
    const RECOVERED: &str = include_str!("../fixtures/junit/recovered.xml");
    /// Two passing hardware tests, one of which needed the rig to reset its
    /// USB host first: the shape of a run on a rig whose host wedges a port.
    const HOST_RESET: &str = include_str!("../fixtures/junit/host-reset.xml");
    /// A health step whose check passed only after the rig reset its USB host.
    const HEALTH_HOST_RESET: &str = include_str!("../fixtures/junit/health-host-reset.xml");

    #[test]
    fn a_health_check_that_needed_a_host_reset_says_so() {
        // Healthy, since every board answered, but a rig that had to reset its
        // USB host to get there must not read as plain "healthy".
        let health = Report::from_junit(HEALTH_HOST_RESET).unwrap().health();
        let Health::Healthy { recovered } = &health else {
            panic!("expected healthy, got {health:?}");
        };
        assert_eq!(recovered.len(), 1, "{recovered:?}");
        let md = health.to_markdown();
        assert!(md.contains("rig healthy"), "{md}");
        assert!(md.contains("USB host"), "{md}");
    }

    fn outcome<'a>(report: &'a Report, name: &str) -> &'a Outcome {
        &report
            .results
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("no test {name} in {report:?}"))
            .outcome
    }

    /// The JUnit for a health step whose test printed no `SKIP:` line:
    /// `NO_BOARDS`' smoke test with its stderr emptied.
    fn healthy_junit() -> String {
        NO_BOARDS.replace("SKIP: the HIL inventory names no boards\n", "")
    }

    #[test]
    fn a_test_that_printed_skip_is_skipped_with_its_reason_not_passed() {
        let report = Report::from_junit(NO_BOARDS).unwrap();
        assert_eq!(
            outcome(&report, HEALTH_TEST),
            &Outcome::Skipped {
                reason: "the HIL inventory names no boards".into()
            }
        );
    }

    #[test]
    fn a_test_that_printed_nothing_is_passed() {
        let report = Report::from_junit(NO_BOARDS).unwrap();
        assert_eq!(
            outcome(&report, "board::tests::only_main_flash_counts_as_booted"),
            &Outcome::Passed
        );
    }

    #[test]
    fn every_skip_line_a_test_printed_is_in_its_reason() {
        let xml = NO_BOARDS.replace(
            "SKIP: the HIL inventory names no boards\n",
            "SKIP: no board for role \"alpha\"\nnoise\nSKIP: no radio for role \"lora\"\n",
        );
        let report = Report::from_junit(&xml).unwrap();
        assert_eq!(
            outcome(&report, HEALTH_TEST),
            &Outcome::Skipped {
                reason: "no board for role \"alpha\"; no radio for role \"lora\"".into()
            }
        );
    }

    #[test]
    fn a_skip_printed_on_stdout_still_counts() {
        // The harness prints to stderr, but a test that used `println!` must
        // not turn a skip back into a pass.
        let xml = NO_BOARDS
            .replace("SKIP: the HIL inventory names no boards\n", "")
            .replace(
                "test every_inventoried_board_answers ... ok\n",
                "SKIP: on stdout\ntest every_inventoried_board_answers ... ok\n",
            );
        let report = Report::from_junit(&xml).unwrap();
        assert_eq!(
            outcome(&report, HEALTH_TEST),
            &Outcome::Skipped {
                reason: "on stdout".into()
            }
        );
    }

    #[test]
    fn skip_must_start_the_line() {
        let xml = NO_BOARDS.replace(
            "SKIP: the HIL inventory names no boards\n",
            "a log line mentioning SKIP: in passing\n",
        );
        let report = Report::from_junit(&xml).unwrap();
        assert_eq!(outcome(&report, HEALTH_TEST), &Outcome::Passed);
    }

    #[test]
    fn a_pass_on_retry_is_flaky_not_passed() {
        let report = Report::from_junit(RETRIES).unwrap();
        let Outcome::Flaky {
            failed_tries,
            first_message,
        } = outcome(&report, "reboots_cleanly")
        else {
            panic!("{report:?}")
        };
        assert_eq!(*failed_tries, 1);
        assert!(
            first_message.starts_with("thread 'reboots_cleanly'"),
            "{first_message}"
        );
    }

    #[test]
    fn a_failure_on_every_try_is_failed() {
        let report = Report::from_junit(RETRIES).unwrap();
        let Outcome::Failed { message } = outcome(&report, "survives_a_burst") else {
            panic!("{report:?}")
        };
        assert!(
            message.starts_with("thread 'survives_a_burst'"),
            "{message}"
        );
        assert_eq!(outcome(&report, "answers_after_reset"), &Outcome::Passed);
    }

    #[test]
    fn unit_tests_are_not_hardware_tests() {
        let report = Report::from_junit(NO_BOARDS).unwrap();
        let hw: Vec<_> = report
            .results
            .iter()
            .filter(|r| r.on_hardware())
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(hw, [HEALTH_TEST, "every_board_runs_the_build_in_this_tree"]);
    }

    #[test]
    fn a_run_where_every_hardware_test_skipped_is_vacuous_though_unit_tests_passed() {
        let report = Report::from_junit(NO_BOARDS).unwrap();
        assert_eq!(report.verdict(), Verdict::Vacuous);
    }

    #[test]
    fn a_run_with_a_failure_or_a_flake_is_failed() {
        assert_eq!(
            Report::from_junit(RETRIES).unwrap().verdict(),
            Verdict::Failed
        );

        let flake_only = Report {
            results: vec![
                TestResult {
                    recovered: vec![],
                    binary: "wayfinder-hil::smoke".into(),
                    name: "a".into(),
                    outcome: Outcome::Passed,
                },
                TestResult {
                    recovered: vec![],
                    binary: "wayfinder-hil::smoke".into(),
                    name: "b".into(),
                    outcome: Outcome::Flaky {
                        failed_tries: 1,
                        first_message: "m".into(),
                    },
                },
            ],
        };
        assert_eq!(flake_only.verdict(), Verdict::Failed);
    }

    #[test]
    fn a_unit_test_failure_fails_the_run() {
        let report = Report {
            results: vec![
                TestResult {
                    recovered: vec![],
                    binary: "wayfinder-hil::smoke".into(),
                    name: "a".into(),
                    outcome: Outcome::Passed,
                },
                TestResult {
                    recovered: vec![],
                    binary: "wayfinder-hil".into(),
                    name: "u".into(),
                    outcome: Outcome::Failed {
                        message: "m".into(),
                    },
                },
            ],
        };
        assert_eq!(report.verdict(), Verdict::Failed);
    }

    #[test]
    fn one_real_hardware_pass_among_skips_is_clean() {
        let report = Report::from_junit(&healthy_junit()).unwrap();
        assert_eq!(report.verdict(), Verdict::Clean);
    }

    #[test]
    fn the_rig_is_healthy_only_when_the_health_test_passed_without_skipping() {
        let healthy = Report::from_junit(&healthy_junit()).unwrap();
        assert_eq!(healthy.health(), Health::Healthy { recovered: vec![] });

        let skipped = Report::from_junit(NO_BOARDS).unwrap();
        let Health::Unhealthy { reason } = skipped.health() else {
            panic!("a skipped health check must not be healthy")
        };
        assert!(
            reason.contains("the HIL inventory names no boards"),
            "{reason}"
        );
    }

    /// A board with no management port is checked only for being on the
    /// hub, and that check completing is health, not a skip: the line the
    /// health test prints for it must leave the rig healthy.
    #[test]
    fn an_unmanaged_board_on_the_hub_leaves_the_rig_healthy() {
        let line = unmanaged_board_on_hub("wl55", "stm32wl55-nucleo");
        assert!(!line.starts_with(SKIP_PREFIX), "{line}");
        assert!(line.contains("\"wl55\""), "{line}");
        assert!(line.contains("stm32wl55-nucleo"), "{line}");

        let junit = NO_BOARDS.replacen(
            "<system-err>SKIP: the HIL inventory names no boards\n",
            &format!("<system-err>{line}\n"),
            1,
        );
        let report = Report::from_junit(&junit).unwrap();
        assert_eq!(outcome(&report, HEALTH_TEST), &Outcome::Passed);
        assert_eq!(report.health(), Health::Healthy { recovered: vec![] });
    }

    #[test]
    fn a_failed_health_test_is_unhealthy_with_its_message() {
        let report = Report {
            results: vec![TestResult {
                recovered: vec![],
                binary: "wayfinder-hil::smoke".into(),
                name: HEALTH_TEST.into(),
                outcome: Outcome::Failed {
                    message: "board alpha did not answer".into(),
                },
            }],
        };
        let Health::Unhealthy { reason } = report.health() else {
            panic!()
        };
        assert!(reason.contains("board alpha did not answer"), "{reason}");
    }

    #[test]
    fn a_flaky_health_test_is_unhealthy() {
        let report = Report {
            results: vec![TestResult {
                recovered: vec![],
                binary: "wayfinder-hil::smoke".into(),
                name: HEALTH_TEST.into(),
                outcome: Outcome::Flaky {
                    failed_tries: 1,
                    first_message: "m".into(),
                },
            }],
        };
        assert!(matches!(report.health(), Health::Unhealthy { .. }));
    }

    #[test]
    fn a_report_without_the_health_test_is_unhealthy() {
        let report = Report::from_junit(RETRIES).unwrap();
        let Health::Unhealthy { reason } = report.health() else {
            panic!()
        };
        assert!(reason.contains(HEALTH_TEST), "{reason}");
    }

    fn recovered<'a>(report: &'a Report, name: &str) -> &'a [String] {
        &report
            .results
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("no {name} in {report:?}"))
            .recovered
    }

    #[test]
    fn a_flake_names_the_board_recovered_before_its_retry() {
        let report = Report::from_junit(RECOVERED).unwrap();
        assert!(matches!(
            outcome(&report, "reboots_cleanly"),
            Outcome::Flaky { .. }
        ));
        let lines = recovered(&report, "reboots_cleanly");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("board \"alpha\""), "{lines:?}");
    }

    #[test]
    fn a_failure_names_the_board_recovered_before_its_retry() {
        // A failed test's retry output sits inside `<rerunFailure>`, not in
        // the test case's own `<system-out>`, which is the first try's.
        let report = Report::from_junit(RECOVERED).unwrap();
        assert!(matches!(
            outcome(&report, "survives_a_burst"),
            Outcome::Failed { .. }
        ));
        let lines = recovered(&report, "survives_a_burst");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("board \"beta\""), "{lines:?}");
        assert!(recovered(&report, "answers_after_reset").is_empty());
    }

    #[test]
    fn a_pass_names_the_host_reset_it_needed() {
        // The summary must say the rig had to reset its USB host to get the
        // test to pass, on the test's own line.
        let report = Report::from_junit(HOST_RESET).unwrap();
        let md = report.to_markdown();
        let line = md
            .lines()
            .find(|l| l.contains("a_reset_restores_the_credential_and_the_clock"))
            .unwrap_or_else(|| panic!("no line for the test in {md}"));
        assert!(line.contains("recovered: board \"alpha\""), "{line}");
        assert!(line.contains("USB host"), "{line}");
        let other = md
            .lines()
            .find(|l| l.contains("set_time_anchors_forward_and_refuses_to_roll_back"))
            .unwrap_or_else(|| panic!("no line for the test in {md}"));
        assert!(!other.contains("recovered"), "{other}");
    }

    /// A pass that needed a host reset is not clean. The reset revives a
    /// board that dropped off the bus, which is what the dwc2 wedge does, but
    /// also what a firmware that wedges its own USB stack does: a clean
    /// verdict would hide exactly that firmware bug. Nor is it a failure:
    /// nothing failed, and the summary says what was recovered.
    #[test]
    fn a_pass_that_needed_a_host_reset_is_recovered_not_clean() {
        let report = Report::from_junit(HOST_RESET).unwrap();
        assert_eq!(report.verdict(), Verdict::Recovered);
        let heading = report.to_markdown().lines().next().unwrap().to_owned();
        assert!(heading.starts_with("## HIL: "), "{heading}");
        assert!(heading.contains("recover"), "{heading}");
        assert!(!heading.ends_with("passed"), "{heading}");
    }

    #[test]
    fn a_failure_outranks_a_recovery() {
        let mut report = Report::from_junit(HOST_RESET).unwrap();
        report
            .results
            .extend(Report::from_junit(RETRIES).unwrap().results);
        assert_eq!(report.verdict(), Verdict::Failed);
    }

    #[test]
    fn a_skip_names_the_host_reset_it_needed() {
        // A test can reset the host attaching one board and then skip for
        // want of another: the reset must not vanish with the pass.
        let report = Report {
            results: vec![TestResult {
                recovered: vec![
                    "board \"alpha\" vanished from the USB bus, so the rig reset \
                                 its USB host and it answered again"
                        .into(),
                ],
                binary: "wayfinder-hil::smoke".into(),
                name: "s".into(),
                outcome: Outcome::Skipped {
                    reason: "no board for role \"beta\"".into(),
                },
            }],
        };
        let md = report.to_markdown();
        let line = md
            .lines()
            .find(|l| l.contains("`s`"))
            .unwrap_or_else(|| panic!("{md}"));
        assert!(line.contains("no board for role"), "{line}");
        assert!(line.contains("recovered: board \"alpha\""), "{line}");
        assert_eq!(report.verdict(), Verdict::Recovered);
    }

    #[test]
    fn an_unhealthy_rig_names_the_host_reset_that_failed() {
        // Before host resets, a health check's first try could carry no
        // recovery line; now it can, and the failed reset is the reason.
        let report = Report {
            results: vec![TestResult {
                recovered: vec![
                    "board \"alpha\" vanished from the USB bus, and the rig could \
                                 not reset its USB host: a rig fault"
                        .into(),
                ],
                binary: "wayfinder-hil::smoke".into(),
                name: HEALTH_TEST.into(),
                outcome: Outcome::Failed {
                    message: "board alpha did not answer".into(),
                },
            }],
        };
        let health = report.health();
        let Health::Unhealthy { reason } = &health else {
            panic!("{health:?}")
        };
        assert!(reason.contains("could not reset its USB host"), "{reason}");
        assert!(
            health
                .to_markdown()
                .contains("could not reset its USB host"),
            "{health:?}"
        );
    }

    #[test]
    fn one_try_can_name_a_host_reset_and_a_power_cycle_in_order() {
        // A retry whose host reset left the board silent goes on to
        // power-cycle it: two lines from one try, both of which the reader
        // needs, in the order they happened.
        let xml = RECOVERED.replace(
            "RECOVERED: board &quot;beta&quot; stopped answering",
            "RECOVERED: board &quot;beta&quot; vanished from the USB bus, so the rig reset its \
             USB host, but the board did not come back\nRECOVERED: board &quot;beta&quot; \
             stopped answering",
        );
        let report = Report::from_junit(&xml).unwrap();
        let lines = recovered(&report, "survives_a_burst");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("USB host"), "{lines:?}");
        assert!(lines[1].contains("power-cycled"), "{lines:?}");
        let md = report.to_markdown();
        let failure = md
            .lines()
            .find(|l| l.contains("`survives_a_burst`"))
            .unwrap_or_else(|| panic!("{md}"));
        let host = failure.find("USB host").unwrap();
        let cycle = failure.find("power-cycled").unwrap();
        assert!(host < cycle, "{failure}");
    }

    #[test]
    fn a_retry_without_a_recovery_names_none() {
        let report = Report::from_junit(RETRIES).unwrap();
        assert!(report.results.iter().all(|r| r.recovered.is_empty()));
    }

    #[test]
    fn a_recovery_does_not_turn_a_flake_into_a_pass() {
        assert_eq!(
            Report::from_junit(RECOVERED).unwrap().verdict(),
            Verdict::Failed
        );
    }

    #[test]
    fn the_summary_says_which_boards_were_power_cycled() {
        let md = Report::from_junit(RECOVERED).unwrap().to_markdown();
        let flake = md
            .lines()
            .find(|l| l.contains("`reboots_cleanly`"))
            .unwrap_or_else(|| panic!("{md}"));
        assert!(flake.contains("board \"alpha\""), "{flake}");
        let failure = md
            .lines()
            .find(|l| l.contains("`survives_a_burst`"))
            .unwrap_or_else(|| panic!("{md}"));
        assert!(failure.contains("board \"beta\""), "{failure}");
    }

    #[test]
    fn a_health_test_that_needed_a_recovery_says_so() {
        let xml = RECOVERED.replace("\"reboots_cleanly\"", &format!("\"{HEALTH_TEST}\""));
        let Health::Unhealthy { reason } = Report::from_junit(&xml).unwrap().health() else {
            panic!("a health test that passed only after a power-cycle is not healthy")
        };
        assert!(reason.contains("board \"alpha\""), "{reason}");
    }

    #[test]
    fn the_summary_names_each_skip_reason_flake_and_failure() {
        let mut report = Report::from_junit(RETRIES).unwrap();
        report
            .results
            .extend(Report::from_junit(NO_BOARDS).unwrap().results);
        let md = report.to_markdown();
        assert!(md.contains("1 failed"), "{md}");
        assert!(md.contains("1 flaky"), "{md}");
        assert!(md.contains("2 skipped"), "{md}");
        assert!(
            md.contains("`wayfinder-hil::resilience` `survives_a_burst`"),
            "{md}"
        );
        assert!(
            md.contains("`wayfinder-hil::resilience` `reboots_cleanly`"),
            "{md}"
        );
        assert!(md.contains("the HIL inventory names no boards"), "{md}");
    }

    #[test]
    fn a_vacuous_run_says_so_in_its_heading() {
        let md = Report::from_junit(NO_BOARDS).unwrap().to_markdown();
        let heading = md.lines().next().unwrap();
        assert!(heading.starts_with("## "), "{md}");
        assert!(heading.contains("no hardware test ran"), "{md}");
    }

    #[test]
    fn an_unhealthy_rig_has_its_own_heading() {
        let md = Health::Unhealthy {
            reason: "board alpha did not answer".into(),
        }
        .to_markdown();
        let heading = md.lines().next().unwrap();
        assert_eq!(heading, "## HIL: rig unhealthy, no test ran");
        assert!(md.contains("board alpha did not answer"), "{md}");
    }

    #[test]
    fn junit_that_is_not_xml_is_an_error() {
        assert!(matches!(
            Report::from_junit("<testsuites>"),
            Err(ReportError::Xml(_))
        ));
    }
}
