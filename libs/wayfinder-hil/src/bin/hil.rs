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
//! could not be flashed or the plan could not be made (the rig's or the
//! job's). The job runs the `hil` its archive carries (`$archive/bin/hil`),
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
