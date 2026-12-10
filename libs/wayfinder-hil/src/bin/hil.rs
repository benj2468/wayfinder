//! The rig's own tool: what is attached, and how the inventory resolves
//! against it.
//!
//! Built from the harness's matching (`wayfinder_hil::listing`), so what it
//! reports is what a test will find. `list` is the first subcommand; design
//! 43's `discover`, `health` and `power` follow it here (roadmap H.6).
//!
//! Exit status, so a script or a workflow step can act on it:
//!
//! - `0`: every part the inventory names was found (or there is no inventory);
//! - `1`: at least one part the inventory names is absent — a rig fault, not a
//!   test failure (design 43 goal 4);
//! - `2`: the inventory is broken or the devices could not be enumerated.

use std::process::ExitCode;

use clap::Parser;
use clap::Subcommand;
use wayfinder_hil::Inventory;
use wayfinder_hil::listing;
use wayfinder_hil::listing::ProbeScan;

#[derive(Parser)]
#[command(about = "Inspect the hardware-in-the-loop rig")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Resolve the inventory against the attached serial devices and probes.
    ///
    /// Contacts no node: a part listed as found has enumerated, not answered.
    List,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::List => list(),
    }
}

fn list() -> ExitCode {
    let inventory = match Inventory::load() {
        Ok(inventory) => inventory,
        Err(e) => {
            println!("error: {:#}", anyhow::Error::from(e));
            return ExitCode::from(2);
        }
    };
    let devices = match wayfinder_hil::usb::enumerate() {
        Ok(devices) => devices,
        Err(e) => {
            println!("error: enumerating serial devices: {e}");
            return ExitCode::from(2);
        }
    };
    let probes = match wayfinder_hil::probe::list() {
        Ok(probes) => ProbeScan::Listed(probes),
        Err(e) => ProbeScan::Failed(format!("{e:#}")),
    };
    let listing = listing::resolve(&inventory, &devices, &probes);
    print!("{listing}");
    if listing.complete() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
