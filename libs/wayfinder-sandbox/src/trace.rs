//! Run a scenario file and print its state over time: this engine's half of
//! the parity test (design 42 §5).
//!
//! The parity test runs one scenario file through both engines and compares
//! steady-state delivery and reroute time, which need delivery *over time*,
//! not only at the end. So [`trace`] prints a [`Snapshot`](crate::Snapshot)
//! every [`TraceOptions::every_ms`] of simulated time as JSON Lines, ending
//! with the state at `duration_s`. A stream's `sent`/`delivered` are
//! cumulative, so a window's delivery is the difference of two lines.
//!
//! The `sandbox-trace` binary is a thin shell over [`parse_args`] and
//! [`trace`]; the logic lives here so it is testable without a process.

use core::fmt;
use std::io::Write;

use crate::Engine;
use crate::Scenario;
use crate::ScenarioError;

/// The step [`parse_args`] uses when `--every-ms` is absent.
pub const DEFAULT_EVERY_MS: u64 = 1000;

/// How to run a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceOptions {
    /// Run with this seed instead of the file's. Exactly the same as editing
    /// the file's `seed`, so a parity sweep over seeds needs one file.
    pub seed: Option<u64>,
    /// Simulated milliseconds between snapshots; at least 1.
    pub every_ms: u64,
}

/// Why a trace did not run, in words for a terminal.
#[derive(Debug)]
pub enum TraceError {
    /// The command line was wrong.
    Usage(String),
    /// The scenario was refused (the engine's reason).
    Scenario(ScenarioError),
    /// Writing the output failed.
    Io(std::io::Error),
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(why) => write!(
                f,
                "{why}\nusage: sandbox-trace <scenario.json | -> [--seed N] [--every-ms MS]"
            ),
            Self::Scenario(e) => e.fmt(f),
            Self::Io(e) => write!(f, "writing the trace: {e}"),
        }
    }
}

impl std::error::Error for TraceError {}

impl From<ScenarioError> for TraceError {
    fn from(e: ScenarioError) -> Self {
        Self::Scenario(e)
    }
}

impl From<std::io::Error> for TraceError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Parse `sandbox-trace`'s arguments (without the program name): one path
/// (`-` for stdin), then optional `--seed N` and `--every-ms MS` in any order.
pub fn parse_args(args: &[String]) -> Result<(String, TraceOptions), TraceError> {
    let usage = |why: String| Err(TraceError::Usage(why));
    let mut path = None;
    let mut opts = TraceOptions {
        seed: None,
        every_ms: DEFAULT_EVERY_MS,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            flag @ ("--seed" | "--every-ms") => {
                let Some(value) = it.next() else {
                    return usage(format!("{flag} needs a value"));
                };
                let Ok(n) = value.parse::<u64>() else {
                    return usage(format!("{flag} takes a whole number, not {value:?}"));
                };
                if flag == "--seed" {
                    opts.seed = Some(n);
                } else {
                    opts.every_ms = n;
                }
            }
            other if other.starts_with("--") => return usage(format!("unknown option {other}")),
            other => {
                if path.replace(other.to_owned()).is_some() {
                    return usage("give exactly one scenario file".into());
                }
            }
        }
    }
    match path {
        Some(path) => Ok((path, opts)),
        None => usage("no scenario file given".into()),
    }
}

/// Run the scenario document `json` and write one JSON [`Snapshot`] per line
/// to `out`: at every multiple of `every_ms` before the run's end, then at
/// the end. Nothing is written if the scenario is refused.
///
/// [`Snapshot`]: crate::Snapshot
pub fn trace(json: &str, opts: &TraceOptions, out: &mut impl Write) -> Result<(), TraceError> {
    if opts.every_ms == 0 {
        return Err(TraceError::Usage("--every-ms must be at least 1".into()));
    }
    let mut scenario: Scenario = serde_json::from_str(json)
        .map_err(|e| ScenarioError(format!("not a valid scenario: {e}")))?;
    if let Some(seed) = opts.seed {
        scenario.seed = seed;
    }
    let mut engine = Engine::new(&scenario)?;
    // Validation bounds the duration to (0, 600] s, so this is exact enough
    // and never overflows; it is the same rounding the engine's clock uses.
    let end_ms = engine.end_ms();
    let mut t_ms = 0;
    while t_ms < end_ms {
        t_ms = t_ms.saturating_add(opts.every_ms).min(end_ms);
        engine.run_until(t_ms);
        serde_json::to_writer(&mut *out, &engine.snapshot()).map_err(std::io::Error::from)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(())
}
