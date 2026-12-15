//! `sandbox-trace <scenario.json | -> [--seed N] [--every-ms MS]`: run a
//! browser-sandbox scenario file on the host and print a snapshot every `MS`
//! simulated milliseconds as JSON Lines. The parity test (design 42 §5) runs
//! it beside the Python simulator; see [`wayfinder_sandbox::trace`].
//!
//! Stdout is the program's product and stderr carries the one-line reason it
//! failed; neither is a log, so this binary writes them directly rather than
//! through `tracing`.

use std::io::Read;
use std::io::Write;
use std::process::ExitCode;

use wayfinder_sandbox::trace::TraceError;
use wayfinder_sandbox::trace::parse_args;
use wayfinder_sandbox::trace::trace;

fn run() -> Result<(), TraceError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (path, opts) = parse_args(&args)?;
    let json = if path == "-" {
        let mut json = String::new();
        std::io::stdin().read_to_string(&mut json)?;
        json
    } else {
        std::fs::read_to_string(&path)?
    };
    trace(
        &json,
        &opts,
        &mut std::io::BufWriter::new(std::io::stdout().lock()),
    )
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Best effort: if stderr is gone there is nowhere left to say it.
            let _ = writeln!(std::io::stderr(), "sandbox-trace: {e}");
            ExitCode::FAILURE
        }
    }
}
