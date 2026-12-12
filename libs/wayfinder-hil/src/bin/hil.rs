//! `hil`: the rig's operator commands, built from the harness itself.
//!
//! ```text
//! hil discover [--inventory <hil.toml>] [--sys <dir>] [--leases <file>]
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

use std::net::SocketAddr;
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;
use std::time::SystemTime;

use anyhow::Context;
use anyhow::bail;
use wayfinder_hil::discover;
use wayfinder_hil::inventory::INVENTORY_PATH_ENV;

/// The rig's inventory (`nix/machines/hil-rig`'s state directory).
const RIG_INVENTORY: &str = "/var/lib/hil-rig/hil.toml";

/// How long a DUT host gets to accept a connection on its management port.
const MGMT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

const USAGE: &str = "usage: hil discover [--inventory <hil.toml>] [--sys <dir>] [--leases <file>]";

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("discover") => discover_cmd(args),
        Some("-h" | "--help") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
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
