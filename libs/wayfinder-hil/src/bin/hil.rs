//! `hil`: the rig's operator commands, built from the harness itself.
//!
//! ```text
//! hil discover [--inventory <hil.toml>] [--sys <dir>] [--leases <file>]
//! WAYFINDER_HIL_FIRMWARE=<dir> hil flash [--check]
//! ```
//!
//! `discover` prints a draft `hil.toml` for whatever is attached (see
//! `wayfinder_hil::discover` for what it can and cannot settle):
//!
//! ```text
//! hil discover                                # review it
//! hil discover > /var/lib/hil-rig/hil.toml
//! ```
//!
//! The current inventory is `--inventory`, else `WAYFINDER_HIL_CONFIG`, else
//! the rig's `/var/lib/hil-rig/hil.toml`; its roles are kept. An absent one
//! reserves nothing.
//!
//! `flash` puts the run's firmware on every inventoried board before the tests
//! (design 43 §4.7 step 3). The decisions live in [`wayfinder_hil::flash`];
//! this runs the plan against the probes and reports. It reads the inventory
//! as the tests do (`WAYFINDER_HIL_CONFIG`), writes each probed board's images
//! from `<dir>`, and waits for the board to answer its management port if its
//! firmware serves one ([`flash::boot_evidence`]; the WL55's does not, so its
//! reset and boot check are the only evidence). It prints the job summary's
//! flash section as markdown on stdout and exits with `hil-report`'s codes:
//! 0 clean, 1 a flashed board never answered (the firmware's fault), 2 a board
//! could not be flashed, the rig failed while attaching to one it had flashed
//! (a USB host reset it did not carry out, a probe that did not come back), or
//! the plan could not be made (the rig's or the job's). The job runs the `hil` its archive carries (`$archive/bin/hil`),
//! so the flash logic is always the run's own commit, not the rig's.
//!
//! `flash --check` touches no board and reads no inventory: it checks that
//! `<dir>` holds every image of every board kind the rig can flash
//! ([`flash::check_images`]), lists them, and exits 0, or names each missing
//! one and exits 1. The archive's build check runs it against the firmware the
//! archive carries, so a board kind missing from the archive is caught before
//! a job's inventory holds one.

use std::net::SocketAddr;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use std::time::SystemTime;

use anyhow::Context;
use anyhow::bail;
use clap::Parser;
use clap::Subcommand;
use clap::error::ErrorKind;
use wayfinder_hil::Board;
use wayfinder_hil::Inventory;
use wayfinder_hil::Node;
use wayfinder_hil::discover;
use wayfinder_hil::firmware::FIRMWARE_DIR_ENV;
use wayfinder_hil::flash;
use wayfinder_hil::flash::AfterWrite;
use wayfinder_hil::flash::Outcome;
use wayfinder_hil::flash::Step;
use wayfinder_hil::flash::Summary;
use wayfinder_hil::flash::Verdict;
use wayfinder_hil::inventory::INVENTORY_PATH_ENV;

/// The rig's inventory (`nix/machines/hil-rig`'s state directory).
const RIG_INVENTORY: &str = "/var/lib/hil-rig/hil.toml";

/// How long a DUT host gets to accept a connection on its management port.
const MGMT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

const USAGE: &str = "usage: hil discover [--inventory <hil.toml>] [--sys <dir>] [--leases <file>]
       WAYFINDER_HIL_FIRMWARE=<dir> hil flash [--check]";

/// The command line. Parsed with [`parse`], never `Cli::parse`: clap's own
/// usage-error exit is 2, which `flash` reserves for the rig's fault.
#[derive(Debug, Parser)]
#[command(
    name = "hil",
    about = "The HIL rig's operator commands, built from the harness itself.",
    subcommand_required = true,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, PartialEq, Eq, Subcommand)]
enum Command {
    /// Print a draft hil.toml for whatever is attached.
    Discover {
        /// The current inventory, whose roles are kept [default:
        /// $WAYFINDER_HIL_CONFIG, else /var/lib/hil-rig/hil.toml].
        #[arg(long, value_name = "HIL.TOML")]
        inventory: Option<PathBuf>,
        /// The USB device tree to read.
        #[arg(long, value_name = "DIR", default_value = discover::USB_DEVICES_DIR)]
        sys: PathBuf,
        /// The DUT segment's DHCP leases.
        #[arg(long, value_name = "FILE", default_value = discover::DUT_LEASES_PATH)]
        leases: PathBuf,
    },
    /// Write $WAYFINDER_HIL_FIRMWARE's images to every inventoried board.
    Flash {
        /// Touch no board: check the directory holds every image the rig can
        /// flash.
        #[arg(long)]
        check: bool,
    },
}

/// What a command line that names no command to run does instead.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// `--help`: the text on stdout, exit 0.
    Help(String),
    /// A usage error outside `flash`'s job path: on stderr, exit 1, as any
    /// other `discover` or `flash --check` error.
    Usage(String),
    /// A usage error in `hil flash` as the job calls it: a rig-fault flash
    /// section on stdout, which the job summary is built from, and exit 2.
    /// The job called it wrongly, so nothing about the firmware was learned.
    FlashRigFault(String),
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
            Refusal::FlashRigFault(text) => {
                print!("{text}");
                ExitCode::from(Verdict::RigFault.exit_code())
            }
        }
    }
}

/// Parse `argv` (program name first) into the command to run, or the
/// [`Refusal`] that replaces it.
fn parse<I, T>(argv: I) -> Result<Command, Refusal>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let _ = (argv.into_iter().count(), ErrorKind::DisplayHelp);
    todo!()
}

/// Each subcommand owns its exit status: `discover` fails with 1, and `flash`
/// keeps `hil-report`'s 0/1/2, where 1 blames the firmware and 2 the rig, so
/// an error of its own must not collapse into a generic 1.
fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("discover") => exit_with(discover_cmd(args)),
        Some("flash") => flash_cmd(args),
        Some("-h" | "--help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

/// A plain command's result as an exit status: 0, or 1 with the error.
fn exit_with(result: anyhow::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hil: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn flash_cmd(mut args: impl Iterator<Item = String>) -> ExitCode {
    let first = args.next();
    if first.as_deref() == Some("--check") {
        if let Some(extra) = args.next() {
            eprintln!("hil: unknown argument {extra:?}\n{USAGE}");
            return ExitCode::FAILURE;
        }
        return exit_with(check_images());
    }
    if let Some(extra) = first {
        // Not the firmware's fault: the job called it wrongly.
        println!("### Flash: rig fault, no plan\n\nunknown argument {extra:?}\n{USAGE}");
        return ExitCode::from(Verdict::RigFault.exit_code());
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            println!("### Flash: rig fault, no plan\n\nstarting the runtime: {e}");
            return ExitCode::from(Verdict::RigFault.exit_code());
        }
    };
    runtime.block_on(flash_all())
}

/// `hil flash --check`: every image the rig could flash is in the firmware
/// directory.
fn check_images() -> anyhow::Result<()> {
    let images = flash::check_images(std::env::var_os(FIRMWARE_DIR_ENV).as_deref())?;
    for image in images {
        println!("{}", image.display());
    }
    Ok(())
}

async fn flash_all() -> ExitCode {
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
                eprintln!("hil flash: {role}: writing {} image(s)", images.len());
                match board.flash_all(&images) {
                    Err(e) => Outcome::FlashFailed {
                        role,
                        error: format!("{e:#}"),
                    },
                    Ok(()) => match flash::after_write(role, images, evidence) {
                        AfterWrite::Done(outcome) => outcome,
                        AfterWrite::Attach { role, images } => {
                            flash::attach_outcome(role, images, reported_build(&board).await)
                        }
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

fn discover_cmd(mut args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    let mut inventory = std::env::var_os(INVENTORY_PATH_ENV)
        .filter(|p| !p.is_empty())
        .map_or_else(|| PathBuf::from(RIG_INVENTORY), PathBuf::from);
    let mut sys = PathBuf::from(discover::USB_DEVICES_DIR);
    let mut leases = PathBuf::from(discover::DUT_LEASES_PATH);
    while let Some(flag) = args.next() {
        let target = match flag.as_str() {
            "--inventory" => &mut inventory,
            "--sys" => &mut sys,
            "--leases" => &mut leases,
            _ => bail!("unknown argument {flag:?}\n{USAGE}"),
        };
        *target = args
            .next()
            .with_context(|| format!("{flag} needs a value\n{USAGE}"))?
            .into();
    }

    let known = match std::fs::read_to_string(&inventory) {
        Ok(text) => discover::Known::from_inventory(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => discover::Known::default(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", inventory.display())),
    };
    let usb =
        discover::enumerate_usb(&sys).with_context(|| format!("reading {}", sys.display()))?;
    let hosts = match std::fs::read_to_string(&leases) {
        Ok(text) => discover::parse_leases(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", leases.display())),
    }
    .into_iter()
    .map(|lease| discover::DutHost {
        mgmt_answers: mgmt_answers(&lease.ip),
        lease,
    })
    .collect::<Vec<_>>();

    let machine = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "this machine".into());
    let header = format!("# Drafted by `hil discover` on {machine} at {}.", utc_now());
    print!("{}", discover::draft(&usb, &hosts, &known, &header));
    Ok(())
}

/// Whether something accepts a TCP connection on `ip`'s management port.
fn mgmt_answers(ip: &str) -> bool {
    format!("{ip}:{}", discover::MGMT_PORT)
        .parse::<SocketAddr>()
        .is_ok_and(|addr| TcpStream::connect_timeout(&addr, MGMT_CONNECT_TIMEOUT).is_ok())
}

/// Now, as `YYYY-MM-DDTHH:MM:SSZ`.
fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's `civil_from_days`, for days since 1970-01-01.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hil(args: &[&str]) -> Result<Command, Refusal> {
        parse(std::iter::once("hil").chain(args.iter().copied()))
    }

    fn usage(args: &[&str]) -> String {
        match hil(args) {
            Err(Refusal::Usage(text)) => text,
            other => panic!("{args:?}: expected a usage error, got {other:?}"),
        }
    }

    fn help(args: &[&str]) -> String {
        match hil(args) {
            Err(Refusal::Help(text)) => text,
            other => panic!("{args:?}: expected help, got {other:?}"),
        }
    }

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn discover_takes_its_three_paths() {
        assert_eq!(
            hil(&[
                "discover",
                "--inventory",
                "/tmp/hil.toml",
                "--sys",
                "/tmp/sys",
                "--leases",
                "/tmp/leases",
            ]),
            Ok(Command::Discover {
                inventory: Some("/tmp/hil.toml".into()),
                sys: "/tmp/sys".into(),
                leases: "/tmp/leases".into(),
            })
        );
    }

    #[test]
    fn discover_defaults_to_the_rigs_paths() {
        assert_eq!(
            hil(&["discover"]),
            Ok(Command::Discover {
                inventory: None,
                sys: discover::USB_DEVICES_DIR.into(),
                leases: discover::DUT_LEASES_PATH.into(),
            })
        );
    }

    #[test]
    fn a_bad_discover_flag_is_a_usage_error() {
        assert!(usage(&["discover", "--bogus"]).contains("--bogus"));
        assert!(usage(&["discover", "--sys"]).contains("--sys"));
    }

    #[test]
    fn flash_with_and_without_check() {
        assert_eq!(hil(&["flash"]), Ok(Command::Flash { check: false }));
        assert_eq!(
            hil(&["flash", "--check"]),
            Ok(Command::Flash { check: true })
        );
    }

    #[test]
    fn a_bad_flash_argument_is_a_rig_fault_in_the_job_summary() {
        for args in [&["flash", "--bogus"][..], &["flash", "extra"]] {
            match hil(args) {
                Err(Refusal::FlashRigFault(text)) => {
                    assert!(
                        text.starts_with("### Flash: rig fault, no plan\n"),
                        "{args:?}: {text}"
                    );
                    assert!(text.contains(args[1]), "{args:?}: {text}");
                }
                other => panic!("{args:?}: expected a rig fault, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_bad_flash_check_argument_is_a_usage_error() {
        // `--check` is the archive's build check, not the job: no summary.
        assert!(usage(&["flash", "--check", "extra"]).contains("extra"));
        assert!(usage(&["flash", "extra", "--check"]).contains("extra"));
    }

    #[test]
    fn no_command_is_a_usage_error() {
        assert!(usage(&[]).contains("discover"));
        assert!(usage(&["bogus"]).contains("bogus"));
    }

    #[test]
    fn help_exits_clean() {
        let top = help(&["--help"]);
        assert!(top.contains("discover") && top.contains("flash"), "{top}");
        assert!(help(&["flash", "--help"]).contains("--check"));
        assert!(help(&["discover", "--help"]).contains("--leases"));
    }

    #[test]
    fn refusals_keep_their_exit_codes() {
        assert_eq!(Refusal::Help(String::new()).emit(), ExitCode::SUCCESS);
        assert_eq!(Refusal::Usage(String::new()).emit(), ExitCode::FAILURE);
        assert_eq!(
            Refusal::FlashRigFault(String::new()).emit(),
            ExitCode::from(2)
        );
    }
}
