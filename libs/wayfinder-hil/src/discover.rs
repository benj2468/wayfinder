//! Drafting a `hil.toml` for whatever is plugged into this machine.
//!
//! `hil discover` prints the draft; this module decides what it says. It
//! replaces `scripts/hil-discover.sh`, which repeated the harness's knowledge
//! of board kinds in shell because the rig could not run anything compiled
//! from here. Built from the harness's own [`BoardKind`] names and checked
//! against its own [`Inventory::parse`], the draft and the harness cannot
//! disagree about what an entry means.
//!
//! A **draft**: it reads USB descriptors from sysfs and classifies by vendor
//! and product id, which settles most of an inventory and cannot settle all of
//! it. What it cannot know is written out as a comment beside the entry rather
//! than guessed, because a wrong guess here is a test driving the wrong board:
//!
//! - **DK or dongle.** Both run the same nRF52840 USB stack and enumerate as
//!   the same `1209:0001` management port, serialled by MAC. A DK's J-Link is a
//!   separate USB device on a separate cable, so nothing on the bus pairs a
//!   probe with its board's management port. With no J-Link present every
//!   management port is a dongle; with one, the operator pairs them, except
//!   where the current inventory already gives a port's serial to a DK.
//! - **Which USB-UART adapter is a RYLR998,** and the frequency it may use.
//! - **Per-port power.** Each device's hub and port is printed, for design 43
//!   §4.5's `power` table; a hub only switches per port if `uhubctl` reports
//!   `ppps` for it, which sysfs does not say.
//! - **A Linux host's credential.** A device on the DUT segment is found from
//!   the rig's DHCP leases and drafted as a `[[host]]`, commented out: the
//!   table needs the path of a credential the rig holds for it (`identity`)
//!   and the node's public key, and neither is on the wire to discover.
//!
//! - **Which Espressif chip a USB-Serial-JTAG is.** Every part with one (S3,
//!   C3, C6, H2) enumerates as `303a:1001` under one product string, so a
//!   new one is drafted commented out with the command that asks the chip.
//!   An inventory that already names it keeps its kind.
//!
//! Roles are the ones the tests ask for (`alpha`, `beta`, `dongle`, `wl55`,
//! `esp`, `lora`, `gateway`). A device the current inventory already names keeps its
//! role, matched by serial (or, for a host, by address), and every role that
//! inventory uses stays reserved: numbering by bus order alone would hand
//! `dongle` to whichever dongle was plugged in last, and a test asking for
//! `dongle` would quietly start driving a different part.
//!
//! [`BoardKind`]: crate::BoardKind
//! [`Inventory::parse`]: crate::Inventory::parse

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;

/// Where the kernel lists USB devices; a fixture tree stands in for it in
/// tests.
pub const USB_DEVICES_DIR: &str = "/sys/bus/usb/devices";

/// The DUT segment's DHCP leases (`nix/machines/hil-rig/dut-network.nix`).
pub const DUT_LEASES_PATH: &str = "/var/lib/dnsmasq/dnsmasq.leases";

/// The port a `wayfinder-tap` serves its management API on by default.
pub const MGMT_PORT: u16 = 7700;

/// One USB device, as sysfs describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsbDevice {
    /// The sysfs name, which is also its bus location (`1-1.3.4`).
    pub name: String,
    /// `idVendor`, four lowercase hex digits.
    pub vendor: String,
    /// `idProduct`, four lowercase hex digits.
    pub product_id: String,
    /// The serial-number string, empty when the device has none.
    pub serial: String,
    /// The product string, empty when the device has none.
    pub product: String,
    /// The first tty one of its interfaces exposes (`ttyACM0`), if any.
    pub tty: Option<String>,
    /// `bDeviceClass`, two hex digits (`09` is a hub).
    pub class: String,
}

/// One DHCP lease on the DUT segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The client's MAC address.
    pub mac: String,
    /// The address it was given.
    pub ip: String,
    /// The hostname it asked for, `*` when none.
    pub hostname: String,
}

/// A Linux host found on the DUT segment, and whether its management API
/// answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DutHost {
    /// Its lease.
    pub lease: Lease,
    /// Whether a TCP connect to [`MGMT_PORT`] succeeded.
    pub mgmt_answers: bool,
}

/// What the current inventory already says: the role each serial (or host
/// address) has, and every role it uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    /// A `usb` or `probe` serial, or a host's `address`, to its role.
    by_key: BTreeMap<String, String>,
    /// A board's `usb` or `probe` serial to its `kind`, for a device the bus
    /// cannot identify on its own (an Espressif USB-Serial-JTAG).
    kind_by_key: BTreeMap<String, String>,
    /// Every role named, whether or not its device is attached.
    roles: BTreeSet<String>,
    /// Why the inventory could not be read, if it could not.
    unreadable: Option<String>,
}

impl Known {
    /// Read the roles out of an inventory's text.
    ///
    /// Deliberately looser than [`Inventory::parse`](crate::Inventory::parse):
    /// an inventory the harness refuses still says which roles are in use, and
    /// the draft must not hand them out again. Text that is not TOML at all
    /// reserves nothing, and the draft says so.
    pub fn from_inventory(text: &str) -> Known {
        let table: toml::Table = match toml::from_str(text) {
            Ok(table) => table,
            Err(e) => {
                return Known {
                    unreadable: Some(e.message().to_string()),
                    ..Known::default()
                };
            }
        };
        let mut known = Known::default();
        for kind in ["board", "radio", "host"] {
            let Some(entries) = table.get(kind).and_then(toml::Value::as_array) else {
                continue;
            };
            for entry in entries.iter().filter_map(toml::Value::as_table) {
                let Some(role) = entry.get("role").and_then(toml::Value::as_str) else {
                    continue;
                };
                known.roles.insert(role.to_string());
                let entry_kind = entry.get("kind").and_then(toml::Value::as_str);
                for key in ["usb", "probe", "address"] {
                    if let Some(value) = entry.get(key).and_then(toml::Value::as_str)
                        && !value.is_empty()
                    {
                        known.by_key.insert(value.to_string(), role.to_string());
                        if let Some(entry_kind) = entry_kind {
                            known
                                .kind_by_key
                                .insert(value.to_string(), entry_kind.to_string());
                        }
                    }
                }
            }
        }
        known
    }
}

/// Read every USB device under `dir` (normally [`USB_DEVICES_DIR`]), sorted
/// by name. Interfaces (`1-1:1.0`) and root hubs (`usb1`) are not devices and
/// are skipped. An absent `dir` is an empty bus, not an error.
pub fn enumerate_usb(dir: &Path) -> std::io::Result<Vec<UsbDevice>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for entry in entries {
        if let Some(name) = entry?.file_name().to_str() {
            names.push(name.to_string());
        }
    }
    names.sort();

    let attr = |name: &str, attr: &str| {
        std::fs::read_to_string(dir.join(name).join(attr))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let mut devices = Vec::new();
    for name in &names {
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let vendor = attr(name, "idVendor");
        if vendor.is_empty() {
            continue;
        }
        devices.push(UsbDevice {
            vendor,
            product_id: attr(name, "idProduct"),
            serial: attr(name, "serial"),
            product: attr(name, "product"),
            tty: tty_of(dir, name, &names),
            class: attr(name, "bDeviceClass"),
            name: name.clone(),
        });
    }
    Ok(devices)
}

/// The first tty an interface of `device` exposes: under the interface's
/// `tty/` for a CDC-ACM port, or directly under it as `ttyUSB*` for a
/// USB-UART adapter. `names` is the sorted listing of `dir`.
fn tty_of(dir: &Path, device: &str, names: &[String]) -> Option<String> {
    let prefix = format!("{device}:");
    names
        .iter()
        .filter(|n| n.starts_with(&prefix))
        .find_map(|iface| {
            let iface = dir.join(iface);
            let first = |path: &Path, wanted: &dyn Fn(&str) -> bool| {
                let mut ttys: Vec<String> = std::fs::read_dir(path)
                    .ok()?
                    .filter_map(|e| e.ok()?.file_name().into_string().ok())
                    .filter(|n| wanted(n))
                    .collect();
                ttys.sort();
                ttys.into_iter().next()
            };
            first(&iface.join("tty"), &|_| true)
                .or_else(|| first(&iface, &|n| n.starts_with("ttyUSB")))
        })
}

/// Parse a dnsmasq lease file: `<expiry> <mac> <ip> <hostname> <client-id>`
/// per line. A line with fewer fields is skipped.
pub fn parse_leases(text: &str) -> Vec<Lease> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let _expiry = fields.next()?;
            Some(Lease {
                mac: fields.next()?.to_string(),
                ip: fields.next()?.to_string(),
                hostname: fields.next()?.to_string(),
            })
        })
        .collect()
}

/// What a USB device is, by vendor and product id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// A SEGGER J-Link: an nRF52840 DK's probe.
    JLink,
    /// An STLINK-V2-1/V3: a NUCLEO-WL55JC's probe and VCP in one.
    StLink,
    /// An Espressif on-die USB-Serial-JTAG: probe and management port in one.
    /// Which part (S3, C3, C6, H2) is not on the bus: every one is
    /// `303a:1001` under the same product string.
    EspJtag,
    /// A board running our firmware: its management port.
    Node,
    /// An nRF52840 dongle in its DFU bootloader.
    Dfu,
    /// A USB-UART adapter, which a RYLR998 may be wired to.
    Uart,
    /// An external hub, a candidate for switched power.
    Hub,
}

fn classify(d: &UsbDevice) -> Option<Class> {
    match (d.vendor.as_str(), d.product_id.as_str()) {
        ("1366", _) => Some(Class::JLink),
        ("0483", "3748" | "374b" | "374d" | "374e" | "374f" | "3752" | "3753" | "3754") => {
            Some(Class::StLink)
        }
        ("1209", "0001") => Some(Class::Node),
        ("303a", "1001") => Some(Class::EspJtag),
        ("1915", "521f") => Some(Class::Dfu),
        ("10c4", "ea60") | ("0403" | "1a86", _) => Some(Class::Uart),
        // Not the Pi's own Microchip hub, which also carries its Ethernet:
        // the same exclusion as the udev rule in `nix/machines/hil-rig`.
        (vendor, _) if d.class == "09" && vendor != "0424" => Some(Class::Hub),
        _ => None,
    }
}

/// `1-1.3.4.4` → `hub 1-1.3.4 port 4`: what `uhubctl -l … -p …` and the
/// inventory's `power` table take. A device on a root port has no parent hub
/// to switch it from.
fn location(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((hub, port)) => format!("hub {hub} port {port}"),
        None => format!("root port {name}"),
    }
}

/// Hands out roles: the one the inventory already gives a key, or else the
/// base name, then `base1`, `base2`… — the first not taken, which it then
/// reserves.
struct Roles<'a> {
    known: &'a Known,
    taken: BTreeSet<String>,
}

impl Roles<'_> {
    fn known(&self, key: &str) -> Option<&str> {
        (!key.is_empty())
            .then(|| self.known.by_key.get(key))
            .flatten()
            .map(String::as_str)
    }

    fn is_taken(&self, role: &str) -> bool {
        self.taken.contains(role)
    }

    fn role_for(&mut self, key: &str, base: &str) -> String {
        if let Some(role) = self.known(key) {
            return role.to_string();
        }
        let mut role = base.to_string();
        let mut n = 0;
        while self.taken.contains(&role) {
            n += 1;
            role = format!("{base}{n}");
        }
        self.taken.insert(role.clone());
        role
    }
}

/// The draft `hil.toml` for `usb` and `hosts`, given what the inventory
/// already says. `header` is the first comment line (who drafted it, where,
/// when).
pub fn draft(usb: &[UsbDevice], hosts: &[DutHost], known: &Known, header: &str) -> String {
    use std::fmt::Write;

    use crate::BoardKind;
    use crate::RadioKind;

    let of = |class: Class| -> Vec<&UsbDevice> {
        usb.iter().filter(|d| classify(d) == Some(class)).collect()
    };
    let (jlinks, stlinks, esps, nodes, dfu, uarts, hubs) = (
        of(Class::JLink),
        of(Class::StLink),
        of(Class::EspJtag),
        of(Class::Node),
        of(Class::Dfu),
        of(Class::Uart),
        of(Class::Hub),
    );
    let tty = |d: &UsbDevice| d.tty.clone().unwrap_or_else(|| "(no tty)".into());
    let mut roles = Roles {
        known,
        taken: known.roles.clone(),
    };

    let mut out = String::new();
    let o = &mut out;
    // `write!` to a `String` cannot fail.
    macro_rules! line {
        ($($arg:tt)*) => { let _ = writeln!(o, $($arg)*); };
    }

    line!("{header}");
    line!("# Review every entry before using it: see the notes beside each.");
    if let Some(reason) = &known.unreadable {
        line!("#");
        line!("# The current inventory could not be read ({reason}),");
        line!("# so no role it names is reserved: check this draft's roles against it.");
    }
    if !hubs.is_empty() {
        line!("#");
        line!("# External hubs (check each with `uhubctl -l <hub>`; per-port power needs `ppps`):");
        for h in &hubs {
            line!(
                "#   {}  {}:{}  {}",
                h.name,
                h.vendor,
                h.product_id,
                h.product
            );
        }
    }

    // nRF52840 DKs: one per J-Link. `alpha` first, then `beta`: the two roles
    // the DK tests ask for. Nothing on the bus pairs a J-Link with its DK's
    // management port, but the inventory may: a port whose serial it gives
    // the DK's role is that DK's `usb`.
    let mut paired = BTreeSet::new();
    let mut unpaired_dks = 0;
    for j in &jlinks {
        let role = if roles.known(&j.serial).is_none() && !roles.is_taken("alpha") {
            roles.role_for("", "alpha")
        } else {
            roles.role_for(&j.serial, "beta")
        };
        let port = nodes
            .iter()
            .find(|n| roles.known(&n.serial) == Some(role.as_str()));
        line!();
        line!("# J-Link {} on {}.", j.serial, location(&j.name));
        match port {
            Some(n) => {
                paired.insert(n.serial.as_str());
                line!("# Its `usb` is the management port the current inventory pairs it with.");
            }
            None => {
                unpaired_dks += 1;
                line!("# Its `usb`: pair it with its board's management port from the list below,");
                line!("# the DK's *nRF USB* connector, not the J-Link's own serial ports.");
            }
        }
        line!("[[board]]");
        line!("role  = \"{role}\"");
        line!("kind  = \"{}\"", BoardKind::Nrf52840Dk.name());
        line!("probe = \"{}\"", j.serial);
        line!(
            "usb   = \"{}\"",
            port.map_or("FILL-IN", |n| n.serial.as_str())
        );
    }

    // Management ports.
    if !jlinks.is_empty() {
        // Some of these belong to the DKs above. List them all; the operator
        // moves each unpaired DK's into its `usb` and keeps at most one as the
        // dongle.
        line!();
        line!("# Wayfinder management ports (1209:0001). Each DK above owns one of");
        line!("# these; the one left over, if any, is the dongle.");
        for n in &nodes {
            line!(
                "#   usb: \"{}\"  /dev/{}  {}",
                n.serial,
                tty(n),
                location(&n.name)
            );
        }
        let (known_left, unknown_left): (Vec<&&UsbDevice>, Vec<&&UsbDevice>) = nodes
            .iter()
            .filter(|n| !paired.contains(n.serial.as_str()))
            .partition(|n| roles.known(&n.serial).is_some());
        // A port the inventory names and no attached DK claims keeps its role.
        for n in known_left {
            line!("[[board]]");
            line!("role = \"{}\"", roles.role_for(&n.serial, "dongle"));
            line!("kind = \"{}\"", BoardKind::Nrf52840Dongle.name());
            line!("usb  = \"{}\"", n.serial);
        }
        if unpaired_dks == 0 {
            // Every DK is paired, so whatever is left is a dongle, serial and all.
            for n in unknown_left {
                line!("[[board]]");
                line!("role = \"{}\"", roles.role_for(&n.serial, "dongle"));
                line!("kind = \"{}\"", BoardKind::Nrf52840Dongle.name());
                line!("usb  = \"{}\"", n.serial);
            }
        } else if unknown_left.len() > unpaired_dks {
            line!("[[board]]");
            line!("role = \"{}\"", roles.role_for("", "dongle"));
            line!("kind = \"{}\"", BoardKind::Nrf52840Dongle.name());
            line!("usb  = \"FILL-IN\"");
        }
    } else {
        // No J-Link, so no DK: every management port is a dongle.
        for n in &nodes {
            line!();
            line!(
                "# Management port /dev/{} on {}.",
                tty(n),
                location(&n.name)
            );
            line!("# No J-Link attached, so this is taken to be a dongle.");
            line!("[[board]]");
            line!("role = \"{}\"", roles.role_for(&n.serial, "dongle"));
            line!("kind = \"{}\"", BoardKind::Nrf52840Dongle.name());
            line!("usb  = \"{}\"", n.serial);
        }
    }

    for f in &dfu {
        line!();
        line!(
            "# A dongle in its DFU bootloader on {} (serial {}).",
            location(&f.name),
            f.serial
        );
        line!("# Flash it and re-run: its management port serial is only known once it");
        line!("# runs our firmware.");
    }

    // NUCLEO-WL55JC: the STLINK carries probe and VCP under one serial.
    for s in &stlinks {
        line!();
        line!(
            "# STLINK {} on {}, VCP /dev/{}.",
            s.product,
            location(&s.name),
            tty(s)
        );
        line!("# Its probe and usb share a serial on this board: see example.hil.toml.");
        line!("[[board]]");
        line!("role  = \"{}\"", roles.role_for(&s.serial, "wl55"));
        line!("kind  = \"{}\"", BoardKind::Stm32wl55Nucleo.name());
        line!("probe = \"{}\"", s.serial);
        line!("usb   = \"{}\"", s.serial);
    }

    // An Espressif part on its native USB: the USB-Serial-JTAG carries probe
    // and management port under one serial, the chip's MAC. The bus does not
    // say which part, so the kind comes from the inventory or from the
    // operator, never from a guess.
    for e in &esps {
        line!();
        line!(
            "# Espressif USB-Serial-JTAG on {}, /dev/{}.",
            location(&e.name),
            tty(e)
        );
        line!("# Its probe and usb share a serial (the chip's MAC): see example.hil.toml.");
        let known_kind = roles.known.kind_by_key.get(&e.serial).cloned();
        let role = roles.role_for(&e.serial, "esp");
        let prefix = match &known_kind {
            Some(_) => "",
            None => {
                line!("# Every Espressif part (S3, C3, C6, H2) enumerates as 303a:1001, so the");
                line!("# chip is not known from the bus. Ask it (this resets the board):");
                line!("#   espflash board-info --port /dev/{}", tty(e));
                line!("# then uncomment this entry with that chip as its kind.");
                "# "
            }
        };
        let kind = known_kind.unwrap_or_else(|| {
            format!(
                "<{}|{}>",
                BoardKind::Esp32s3.name(),
                BoardKind::Esp32c6.name()
            )
        });
        line!("{prefix}[[board]]");
        line!("{prefix}role  = \"{role}\"");
        line!("{prefix}kind  = \"{kind}\"");
        line!("{prefix}probe = \"{}\"", e.serial);
        line!("{prefix}usb   = \"{}\"", e.serial);
    }

    // USB-UART adapters: RYLR998 candidates.
    for u in &uarts {
        line!();
        line!(
            "# USB-UART adapter {} on {}, /dev/{}.",
            u.product,
            location(&u.name),
            tty(u)
        );
        line!("# A RYLR998 only if that is what is wired to it. An original ESP32's");
        line!("# bridge looks the same: one would be a `kind = \"esp32\"` board, no probe.");
        if u.serial == "0001" || u.serial.is_empty() {
            line!(
                "# Its serial ({}) is a factory default, shared by every such adapter:",
                u.serial
            );
            line!("# it identifies this one only while it is the only one attached.");
        }
        // The inventory may already say which: a bridge it names as a board
        // (an original ESP32) stays that board, its kind kept, no probe.
        let known_board = roles
            .known
            .kind_by_key
            .get(&u.serial)
            .and_then(|k| BoardKind::ALL.into_iter().find(|b| b.name() == k));
        if let Some(kind) = known_board {
            line!("# The current inventory names it as a board.");
            line!("[[board]]");
            line!("role = \"{}\"", roles.role_for(&u.serial, "esp32"));
            line!("kind = \"{}\"", kind.name());
            line!("usb  = \"{}\"", u.serial);
            continue;
        }
        line!("# frequency_hz: the licence-free band where the rig is (902-928 MHz US).");
        line!("[[radio]]");
        line!("role         = \"{}\"", roles.role_for(&u.serial, "lora"));
        line!("kind         = \"{}\"", RadioKind::Rylr998.name());
        line!("usb          = \"{}\"", u.serial);
        line!("frequency_hz = 915000000");
    }

    // Linux hosts on the DUT segment.
    for h in hosts {
        let Lease { mac, ip, hostname } = &h.lease;
        let address = format!("{ip}:{MGMT_PORT}");
        let mgmt = if h.mgmt_answers {
            format!("its management API answers on :{MGMT_PORT}")
        } else {
            format!("nothing listens on :{MGMT_PORT} yet (no wayfinder-tap running)")
        };
        line!();
        line!("# Linux host {hostname} ({mac}) at {ip} on the DUT segment; {mgmt}.");
        line!("# Uncomment once the rig holds a credential for it: `identity` names the");
        line!("# seed the rig authenticates with, and `node_key` is the node's public key");
        line!("# (64 hex digits; leave it out only when `identity` is the node's own seed).");
        line!("# [[host]]");
        line!("# role     = \"{}\"", roles.role_for(&address, "gateway"));
        line!("# address  = \"{address}\"");
        line!("# deploy   = \"root@{ip}\"");
        line!("# identity = \"/var/lib/hil-rig/FILL-IN.seed\"");
        line!("# node_key = \"FILL-IN\"");
    }

    if jlinks.len()
        + stlinks.len()
        + esps.len()
        + nodes.len()
        + uarts.len()
        + dfu.len()
        + hosts.len()
        == 0
    {
        line!();
        line!("# Nothing recognised is attached. `lsusb` shows what the kernel sees.");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Inventory;

    fn dev(name: &str, vid: &str, pid: &str, serial: &str, tty: Option<&str>) -> UsbDevice {
        UsbDevice {
            name: name.into(),
            vendor: vid.into(),
            product_id: pid.into(),
            serial: serial.into(),
            product: String::new(),
            tty: tty.map(Into::into),
            class: "00".into(),
        }
    }

    fn dongle(name: &str, serial: &str, tty: &str) -> UsbDevice {
        dev(name, "1209", "0001", serial, Some(tty))
    }

    fn jlink(name: &str, serial: &str) -> UsbDevice {
        dev(name, "1366", "1051", serial, None)
    }

    fn hub(name: &str, vid: &str, pid: &str) -> UsbDevice {
        UsbDevice {
            class: "09".into(),
            ..dev(name, vid, pid, "", None)
        }
    }

    fn host(ip: &str, mgmt_answers: bool) -> DutHost {
        DutHost {
            lease: Lease {
                mac: "a2:a1:3e:58:6e:7c".into(),
                ip: ip.into(),
                hostname: "nanopi".into(),
            },
            mgmt_answers,
        }
    }

    fn run(usb: &[UsbDevice], hosts: &[DutHost], inventory: &str) -> String {
        draft(
            usb,
            hosts,
            &Known::from_inventory(inventory),
            "# Drafted by test.",
        )
    }

    /// Each drafted table, as its name and its `key = value` fields in order,
    /// quotes stripped. With `commented`, the tables behind a `# `.
    fn entries(text: &str, commented: bool) -> Vec<Vec<(String, String)>> {
        let prefix = if commented { "# " } else { "" };
        let mut out: Vec<Vec<(String, String)>> = Vec::new();
        for line in text.lines() {
            let Some(line) = line.strip_prefix(prefix) else {
                continue;
            };
            if let Some(table) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
                out.push(vec![("table".into(), table.into())]);
            } else if let (Some(entry), Some((k, v))) = (out.last_mut(), line.split_once('=')) {
                let k = k.trim();
                if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    entry.push((k.into(), v.trim().trim_matches('"').into()));
                }
            }
        }
        out
    }

    fn field<'a>(entry: &'a [(String, String)], key: &str) -> Option<&'a str> {
        entry
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn roles(text: &str) -> Vec<String> {
        entries(text, false)
            .iter()
            .filter_map(|e| field(e, "role").map(String::from))
            .collect()
    }

    fn pairs(entry: &[(&str, &str)]) -> Vec<(String, String)> {
        entry
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn nothing_attached_says_so() {
        let out = run(&[], &[], "");
        assert!(entries(&out, false).is_empty(), "{out}");
        assert!(out.contains("Nothing recognised is attached"), "{out}");
    }

    #[test]
    fn one_of_each_is_drafted_with_the_harness_kind_names() {
        let usb = [
            dongle("1-1.3.4.4", "D20FDF88F6BF", "ttyACM0"),
            dev(
                "1-1.3.1",
                "0483",
                "374e",
                "003900314142500E20353451",
                Some("ttyACM2"),
            ),
            dev("1-1.3.2", "10c4", "ea60", "A1B2", Some("ttyUSB0")),
        ];
        let out = run(&usb, &[], "");
        assert_eq!(
            entries(&out, false),
            vec![
                pairs(&[
                    ("table", "board"),
                    ("role", "dongle"),
                    ("kind", "nrf52840-dongle"),
                    ("usb", "D20FDF88F6BF"),
                ]),
                pairs(&[
                    ("table", "board"),
                    ("role", "wl55"),
                    ("kind", "stm32wl55-nucleo"),
                    ("probe", "003900314142500E20353451"),
                    ("usb", "003900314142500E20353451"),
                ]),
                pairs(&[
                    ("table", "radio"),
                    ("role", "lora"),
                    ("kind", "rylr998"),
                    ("usb", "A1B2"),
                    ("frequency_hz", "915000000"),
                ]),
            ],
            "{out}"
        );
    }

    /// The point of building this from the harness: what it drafts for a rig
    /// it can settle alone is an inventory the harness loads as written, with
    /// the roles the draft chose.
    #[test]
    fn a_settled_draft_is_an_inventory_the_harness_loads() {
        let usb = [
            dongle("1-1.3.3", "BE6473473CF1", "ttyACM1"),
            dongle("1-1.3.4.4", "D20FDF88F6BF", "ttyACM0"),
            dev("1-1.3.1", "0483", "374e", "0039003141", Some("ttyACM2")),
            dev("1-1.3.2", "10c4", "ea60", "A1B2", Some("ttyUSB0")),
        ];
        let out = run(&usb, &[host("10.77.0.10", true)], "");
        let inventory = Inventory::parse(&out, Path::new("draft.toml"))
            .unwrap_or_else(|e| panic!("{e}\n{out}"));
        // New devices take roles in bus order.
        assert_eq!(inventory.board("dongle").unwrap().usb, "BE6473473CF1");
        assert_eq!(inventory.board("dongle1").unwrap().usb, "D20FDF88F6BF");
        assert_eq!(inventory.board("wl55").unwrap().usb, "0039003141");
        assert_eq!(inventory.radio("lora").unwrap().usb, "A1B2");
        assert!(inventory.hosts().is_empty());
    }

    /// `303a:1001` is Espressif's USB-Serial-JTAG on *every* part that has
    /// one (S3, C3, C6, H2), under one product string, so the bus does not
    /// say which chip it is. A new one is drafted commented out, with its
    /// probe and usb filled in and the command that asks the chip, rather than
    /// guessed: a C6 drafted as an S3 would be driven with the S3's flash
    /// algorithm. It is not silently passed over either (wf-360).
    #[test]
    fn an_espressif_usb_jtag_is_drafted_without_guessing_its_chip() {
        let usb = [dev(
            "1-1.3.2",
            "303a",
            "1001",
            "AC:EB:E6:0B:AA:2C",
            Some("ttyACM5"),
        )];
        let out = run(&usb, &[], "");
        assert_eq!(
            entries(&out, false),
            Vec::<Vec<(String, String)>>::new(),
            "{out}"
        );
        assert_eq!(
            entries(&out, true),
            vec![pairs(&[
                ("table", "board"),
                ("role", "esp"),
                ("kind", "<esp32s3|esp32c6>"),
                ("probe", "AC:EB:E6:0B:AA:2C"),
                ("usb", "AC:EB:E6:0B:AA:2C"),
            ])],
            "{out}"
        );
        assert!(
            out.contains("espflash board-info --port /dev/ttyACM5"),
            "{out}"
        );
        assert!(!out.contains("Nothing recognised"), "{out}");
        Inventory::parse(&out, Path::new("draft.toml")).unwrap_or_else(|e| panic!("{e}\n{out}"));
    }

    /// Once the inventory names the chip, the draft keeps it: the kind comes
    /// from the operator's entry, matched by serial, as the role does.
    #[test]
    fn a_known_esp32c6_keeps_its_role_and_kind() {
        let usb = [dev(
            "1-1.3.2",
            "303a",
            "1001",
            "AC:EB:E6:0B:AA:2C",
            Some("ttyACM5"),
        )];
        let out = run(
            &usb,
            &[],
            r#"
[[board]]
role  = "c6"
kind  = "esp32c6"
probe = "AC:EB:E6:0B:AA:2C"
usb   = "AC:EB:E6:0B:AA:2C"
"#,
        );
        assert_eq!(
            entries(&out, false),
            vec![pairs(&[
                ("table", "board"),
                ("role", "c6"),
                ("kind", "esp32c6"),
                ("probe", "AC:EB:E6:0B:AA:2C"),
                ("usb", "AC:EB:E6:0B:AA:2C"),
            ])],
            "{out}"
        );
        let inventory = Inventory::parse(&out, Path::new("draft.toml"))
            .unwrap_or_else(|e| panic!("{e}\n{out}"));
        assert_eq!(
            inventory.board("c6").unwrap().kind,
            crate::BoardKind::Esp32c6
        );
    }

    /// The original ESP32 reaches the host through the same CP2102/CH340
    /// bridges a RYLR998 does, so a USB-UART adapter's draft says it may be
    /// either: the bus cannot tell them apart.
    #[test]
    fn a_usb_uart_adapter_may_be_an_original_esp32() {
        let usb = [dev("1-1.3.2", "10c4", "ea60", "A1B2", Some("ttyUSB0"))];
        let out = run(&usb, &[], "");
        assert!(out.contains("original ESP32"), "{out}");
    }

    /// A USB-UART adapter the inventory already names as an original ESP32
    /// stays that board. The bus cannot tell its bridge from a RYLR998's, but
    /// the inventory can: redrafting it as a `[[radio]]` would have the harness
    /// send AT commands to a management port.
    #[test]
    fn a_known_esp32_keeps_its_role_and_kind() {
        let usb = [dev("1-1.3.2", "10c4", "ea60", "02A5F1E3", Some("ttyUSB0"))];
        let out = run(
            &usb,
            &[],
            r#"
[[board]]
role = "esp32"
kind = "esp32"
usb  = "02A5F1E3"
"#,
        );
        assert_eq!(
            entries(&out, false),
            vec![pairs(&[
                ("table", "board"),
                ("role", "esp32"),
                ("kind", "esp32"),
                ("usb", "02A5F1E3"),
            ])],
            "{out}"
        );
        let inventory = Inventory::parse(&out, Path::new("draft.toml"))
            .unwrap_or_else(|e| panic!("{e}\n{out}"));
        assert_eq!(
            inventory.board("esp32").unwrap().kind,
            crate::BoardKind::Esp32
        );
        assert!(inventory.radio("esp32").is_err(), "{out}");
    }

    /// A known S3 keeps its role, matched by serial.
    #[test]
    fn a_known_esp32s3_keeps_its_role() {
        let usb = [dev(
            "1-1.3.2",
            "303a",
            "1001",
            "C4:9E:7E:12:B8:08",
            Some("ttyACM3"),
        )];
        let out = run(
            &usb,
            &[],
            r#"
[[board]]
role  = "s3"
kind  = "esp32s3"
probe = "C4:9E:7E:12:B8:08"
usb   = "C4:9E:7E:12:B8:08"
"#,
        );
        assert_eq!(roles(&out), ["s3"], "{out}");
        assert_eq!(
            field(&entries(&out, false)[0], "kind"),
            Some("esp32s3"),
            "{out}"
        );
    }

    /// The harness rejects an inventory that names a role twice.
    #[test]
    fn two_new_dongles_get_distinct_roles() {
        let usb = [
            dongle("1-1.3.3", "BE6473473CF1", "ttyACM1"),
            dongle("1-1.3.4.4", "D20FDF88F6BF", "ttyACM0"),
        ];
        let mut got = roles(&run(&usb, &[], ""));
        got.sort();
        assert_eq!(got, ["dongle", "dongle1"]);
    }

    #[test]
    fn two_jlinks_are_alpha_and_beta() {
        let usb = [
            jlink("1-1.3.1", "001050288335"),
            jlink("1-1.3.2", "001050288336"),
        ];
        let out = run(&usb, &[], "");
        let mut got = roles(&out);
        got.retain(|r| r != "dongle");
        got.sort();
        assert_eq!(got, ["alpha", "beta"], "{out}");
        // A DK's management port is not on the J-Link's cable, so its `usb`
        // is left for the operator rather than guessed.
        for e in entries(&out, false) {
            if field(&e, "kind") == Some("nrf52840-dk") {
                assert_eq!(field(&e, "usb"), Some("FILL-IN"), "{out}");
            }
        }
    }

    /// Plugging in a second dongle must not rename the one already
    /// inventoried, whichever sysfs lists first.
    #[test]
    fn a_known_serial_keeps_its_role() {
        let usb = [
            dongle("1-1.3.3", "BE6473473CF1", "ttyACM1"),
            dongle("1-1.3.4.4", "D20FDF88F6BF", "ttyACM0"),
        ];
        let inventory =
            "[[board]]\nrole = \"dongle\"\nkind = \"nrf52840-dongle\"\nusb  = \"D20FDF88F6BF\"\n";
        let by_serial: BTreeMap<String, String> = entries(&run(&usb, &[], inventory), false)
            .iter()
            .map(|e| {
                (
                    field(e, "usb").unwrap().to_string(),
                    field(e, "role").unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            by_serial,
            BTreeMap::from([
                ("D20FDF88F6BF".to_string(), "dongle".to_string()),
                ("BE6473473CF1".to_string(), "dongle1".to_string()),
            ])
        );
    }

    /// With a J-Link attached, the management ports cannot all be paired by
    /// bus alone, but the inventory pairs the ones it knows: a DK keeps its
    /// `usb`, and the dongle keeps its role and serial instead of being
    /// redrafted as a fresh `dongle1` with `FILL-IN`.
    #[test]
    fn a_known_dongle_keeps_its_role_beside_a_jlink() {
        let usb = [
            jlink("1-1.3.1", "J"),
            dongle("1-1.3.2", "A", "ttyACM0"),
            dongle("1-1.3.3", "D", "ttyACM1"),
        ];
        let inventory = "[[board]]\nrole = \"alpha\"\nkind = \"nrf52840-dk\"\nprobe = \"J\"\nusb = \"A\"\n\n\
                         [[board]]\nrole = \"dongle\"\nkind = \"nrf52840-dongle\"\nusb = \"D\"\n";
        let out = run(&usb, &[], inventory);
        assert_eq!(
            entries(&out, false),
            vec![
                pairs(&[
                    ("table", "board"),
                    ("role", "alpha"),
                    ("kind", "nrf52840-dk"),
                    ("probe", "J"),
                    ("usb", "A"),
                ]),
                pairs(&[
                    ("table", "board"),
                    ("role", "dongle"),
                    ("kind", "nrf52840-dongle"),
                    ("usb", "D"),
                ]),
            ],
            "{out}"
        );
        Inventory::parse(&out, Path::new("draft.toml")).unwrap_or_else(|e| panic!("{e}\n{out}"));
    }

    /// A management port nobody knows, beside a DK whose port is known, can
    /// only be the dongle: it is drafted with its serial.
    #[test]
    fn an_unknown_port_beside_a_paired_dk_is_the_dongle() {
        let usb = [
            jlink("1-1.3.1", "J"),
            dongle("1-1.3.2", "A", "ttyACM0"),
            dongle("1-1.3.3", "N", "ttyACM1"),
        ];
        let inventory =
            "[[board]]\nrole = \"alpha\"\nkind = \"nrf52840-dk\"\nprobe = \"J\"\nusb = \"A\"\n";
        let out = run(&usb, &[], inventory);
        let dongles: Vec<_> = entries(&out, false)
            .into_iter()
            .filter(|e| field(e, "kind") == Some("nrf52840-dongle"))
            .collect();
        assert_eq!(
            dongles,
            vec![pairs(&[
                ("table", "board"),
                ("role", "dongle"),
                ("kind", "nrf52840-dongle"),
                ("usb", "N"),
            ])],
            "{out}"
        );
    }

    #[test]
    fn a_role_in_the_inventory_stays_reserved_while_unplugged() {
        let usb = [dongle("1-1.3.3", "BE6473473CF1", "ttyACM1")];
        let inventory =
            "[[board]]\nrole = \"dongle\"\nkind = \"nrf52840-dongle\"\nusb  = \"D20FDF88F6BF\"\n";
        assert_eq!(roles(&run(&usb, &[], inventory)), ["dongle1"]);
    }

    /// An inventory the harness would refuse (here, a duplicate role and a
    /// field it does not know) still reserves the roles it names.
    #[test]
    fn an_inventory_the_harness_refuses_still_reserves_its_roles() {
        let usb = [dongle("1-1.3.3", "BE6473473CF1", "ttyACM1")];
        let inventory = "[[board]]\nrole = \"dongle\"\nkind = \"nrf52840-dongle\"\nusb = \"X\"\nnew_field = 1\n\
                         [[radio]]\nrole = \"dongle\"\nkind = \"rylr998\"\nusb = \"Y\"\n";
        assert!(Inventory::parse(inventory, Path::new("hil.toml")).is_err());
        assert_eq!(roles(&run(&usb, &[], inventory)), ["dongle1"]);
    }

    /// Text that is not TOML reserves nothing, and the draft says it could
    /// not read it rather than quietly ignoring it.
    #[test]
    fn an_unreadable_inventory_is_named_in_the_draft() {
        let usb = [dongle("1-1.3.3", "BE6473473CF1", "ttyACM1")];
        let out = run(&usb, &[], "[[board]\nrole = ");
        assert_eq!(roles(&out), ["dongle"]);
        assert!(out.contains("could not be read"), "{out}");
    }

    #[test]
    fn the_pis_own_hub_is_not_offered_for_power() {
        let usb = [
            hub("1-1", "0424", "9514"),
            UsbDevice {
                product: "USB2.1 Hub".into(),
                ..hub("1-1.3", "0bda", "5411")
            },
        ];
        let out = run(&usb, &[], "");
        assert!(out.contains("1-1.3  0bda:5411"), "{out}");
        assert!(!out.contains("0424:9514"), "{out}");
    }

    /// `1-1.3.4.4` is port 4 of hub `1-1.3.4`: what `uhubctl -l … -p …` and
    /// the inventory's `power` table take.
    #[test]
    fn a_device_location_is_given_as_hub_and_port() {
        let out = run(&[dongle("1-1.3.4.4", "D20FDF88F6BF", "ttyACM0")], &[], "");
        assert!(out.contains("hub 1-1.3.4 port 4"), "{out}");
        let out = run(&[dongle("1-1", "D20FDF88F6BF", "ttyACM0")], &[], "");
        assert!(out.contains("root port 1-1"), "{out}");
    }

    /// Commented out: the harness would load it, but it needs a credential
    /// the rig holds for this node and the node's key, which discovery cannot
    /// know.
    #[test]
    fn a_dut_lease_is_drafted_as_a_commented_host() {
        let out = run(&[], &[host("10.77.0.10", true)], "");
        assert!(entries(&out, false).is_empty(), "{out}");
        let hosts = entries(&out, true);
        assert_eq!(hosts.len(), 1, "{out}");
        assert_eq!(field(&hosts[0], "table"), Some("host"));
        assert_eq!(field(&hosts[0], "role"), Some("gateway"));
        assert_eq!(field(&hosts[0], "address"), Some("10.77.0.10:7700"));
        assert_eq!(field(&hosts[0], "deploy"), Some("root@10.77.0.10"));
        assert!(field(&hosts[0], "identity").is_some(), "{out}");
        assert!(field(&hosts[0], "node_key").is_some(), "{out}");
        assert!(out.contains("answers on :7700"), "{out}");
        assert!(!out.contains("Nothing recognised"), "{out}");

        let out = run(&[], &[host("10.77.0.10", false)], "");
        assert!(out.contains("nothing listens on :7700"), "{out}");
    }

    /// A host the inventory already has, matched by address, keeps its role.
    #[test]
    fn a_known_host_keeps_its_role() {
        let inventory = "[[host]]\nrole = \"nanopi\"\naddress = \"10.77.0.10:7700\"\n\
                         deploy = \"root@10.77.0.10\"\nidentity = \"/x\"\n";
        let out = run(&[], &[host("10.77.0.10", true)], inventory);
        assert_eq!(field(&entries(&out, true)[0], "role"), Some("nanopi"));
    }

    #[test]
    fn leases_parse_one_per_line() {
        let text = "1796748716 a2:a1:3e:58:6e:7c 10.77.0.10 nanopi *\n\
                    short line\n\
                    1796748717 a2:a1:3e:58:6e:7d 10.77.0.11 * 01:a2\n";
        assert_eq!(
            parse_leases(text),
            [
                Lease {
                    mac: "a2:a1:3e:58:6e:7c".into(),
                    ip: "10.77.0.10".into(),
                    hostname: "nanopi".into(),
                },
                Lease {
                    mac: "a2:a1:3e:58:6e:7d".into(),
                    ip: "10.77.0.11".into(),
                    hostname: "*".into(),
                },
            ]
        );
    }

    /// The sysfs walk, against a tree laid out as the kernel lays it out:
    /// device directories named by bus location, their interfaces beside them
    /// as `<device>:<config>.<interface>`, a tty under an interface.
    #[test]
    fn enumerates_a_sysfs_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |rel: &str, contents: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        };
        // The root hub: not a device of ours.
        write("usb1/idVendor", "1d6b\n");
        write("1-1.3/idVendor", "0bda\n");
        write("1-1.3/idProduct", "5411\n");
        write("1-1.3/bDeviceClass", "09\n");
        write("1-1.3/product", "USB2.1 Hub\n");
        write("1-1.3.4/idVendor", "1209\n");
        write("1-1.3.4/idProduct", "0001\n");
        write("1-1.3.4/serial", "D20FDF88F6BF\n");
        write("1-1.3.4/bDeviceClass", "ef\n");
        std::fs::create_dir_all(root.join("1-1.3.4:1.0/tty/ttyACM0")).unwrap();
        // An interface directory: not a device either.
        write("1-1.3.4:1.0/bInterfaceClass", "02\n");

        let got = enumerate_usb(root).unwrap();
        assert_eq!(
            got,
            [
                UsbDevice {
                    name: "1-1.3".into(),
                    vendor: "0bda".into(),
                    product_id: "5411".into(),
                    serial: String::new(),
                    product: "USB2.1 Hub".into(),
                    tty: None,
                    class: "09".into(),
                },
                UsbDevice {
                    name: "1-1.3.4".into(),
                    vendor: "1209".into(),
                    product_id: "0001".into(),
                    serial: "D20FDF88F6BF".into(),
                    product: String::new(),
                    tty: Some("ttyACM0".into()),
                    class: "ef".into(),
                },
            ]
        );
        assert_eq!(enumerate_usb(&root.join("absent")).unwrap(), []);
    }

    /// A USB-UART adapter's `ttyUSB*` sits directly under its interface, not
    /// under a `tty/` directory as a CDC-ACM port's does.
    #[test]
    fn finds_a_usb_uart_tty_beside_its_interface() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("1-1.2")).unwrap();
        std::fs::write(root.join("1-1.2/idVendor"), "10c4\n").unwrap();
        std::fs::create_dir_all(root.join("1-1.2:1.0/ttyUSB0")).unwrap();
        assert_eq!(
            enumerate_usb(root).unwrap()[0].tty.as_deref(),
            Some("ttyUSB0")
        );
    }
}
