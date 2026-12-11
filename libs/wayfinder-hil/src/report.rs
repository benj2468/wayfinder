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

/// The line prefix a hardware test prints when it skips, as [`crate::rig`]
/// and the tests that skip by hand write it.
pub const SKIP_PREFIX: &str = "SKIP: ";

/// The test whose result is the rig's health (design 43 §4.7 step 1).
pub const HEALTH_TEST: &str = "every_inventoried_board_answers";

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
}

impl TestResult {
    /// Whether this test drives hardware: it lives in an integration test
    /// binary rather than a library's unit tests. Every hardware test is in
    /// `libs/wayfinder-hil/tests/`, and the library's own unit tests are host
    /// tests that run in CI as well, so they cannot make a rig run count as
    /// having tested something.
    pub fn on_hardware(&self) -> bool {
        todo!()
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
}

/// The rig's health, read from a run of [`HEALTH_TEST`] alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// Every inventoried board answered.
    Healthy,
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
    pub fn from_junit(_xml: &str) -> Result<Self, ReportError> {
        todo!()
    }

    /// The run's verdict. See [`Verdict`].
    pub fn verdict(&self) -> Verdict {
        todo!()
    }

    /// The rig's health, read from a report of the health step's run.
    ///
    /// Healthy only if [`HEALTH_TEST`] is in the report and passed without
    /// skipping: a skip means the rig has no inventory to check, and a report
    /// without the test means the step did not run it, and either way nothing
    /// says the boards answer.
    pub fn health(&self) -> Health {
        todo!()
    }

    /// The job summary for the test run, in GitHub-flavoured markdown.
    pub fn to_markdown(&self) -> String {
        todo!()
    }
}

impl Health {
    /// The job summary for the health step, in GitHub-flavoured markdown.
    /// An unhealthy rig gets its own heading, never the test run's.
    pub fn to_markdown(&self) -> String {
        todo!()
    }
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
                    binary: "wayfinder-hil::smoke".into(),
                    name: "a".into(),
                    outcome: Outcome::Passed,
                },
                TestResult {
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
                    binary: "wayfinder-hil::smoke".into(),
                    name: "a".into(),
                    outcome: Outcome::Passed,
                },
                TestResult {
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
        assert_eq!(healthy.health(), Health::Healthy);

        let skipped = Report::from_junit(NO_BOARDS).unwrap();
        let Health::Unhealthy { reason } = skipped.health() else {
            panic!("a skipped health check must not be healthy")
        };
        assert!(
            reason.contains("the HIL inventory names no boards"),
            "{reason}"
        );
    }

    #[test]
    fn a_failed_health_test_is_unhealthy_with_its_message() {
        let report = Report {
            results: vec![TestResult {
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
