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
//!   management port is a dongle; with one, the operator pairs them.
//! - **Which USB-UART adapter is a RYLR998,** and the frequency it may use.
//! - **Per-port power.** Each device's hub and port is printed, for design 43
//!   §4.5's `power` table; a hub only switches per port if `uhubctl` reports
//!   `ppps` for it, which sysfs does not say.
//! - **A Linux host's credential.** A device on the DUT segment is found from
//!   the rig's DHCP leases and drafted as a `[[host]]`, commented out: the
//!   table needs the path of a credential the rig holds for it (`identity`)
//!   and the node's public key, and neither is on the wire to discover.
//!
//! Roles are the ones the tests ask for (`alpha`, `beta`, `dongle`, `wl55`,
//! `lora`, `gateway`). A device the current inventory already names keeps its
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
    pub fn from_inventory(_text: &str) -> Known {
        Known::default()
    }
}

/// Read every USB device under `dir` (normally [`USB_DEVICES_DIR`]), sorted
/// by name. Interfaces (`1-1:1.0`) and root hubs (`usb1`) are not devices and
/// are skipped. An absent `dir` is an empty bus, not an error.
pub fn enumerate_usb(_dir: &Path) -> std::io::Result<Vec<UsbDevice>> {
    Ok(Vec::new())
}

/// Parse a dnsmasq lease file: `<expiry> <mac> <ip> <hostname> <client-id>`
/// per line. A line with fewer fields is skipped.
pub fn parse_leases(_text: &str) -> Vec<Lease> {
    Vec::new()
}

/// The draft `hil.toml` for `usb` and `hosts`, given what the inventory
/// already says. `header` is the first comment line (who drafted it, where,
/// when).
pub fn draft(_usb: &[UsbDevice], _hosts: &[DutHost], _known: &Known, _header: &str) -> String {
    String::new()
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
        assert_eq!(inventory.board("dongle").unwrap().usb, "D20FDF88F6BF");
        assert_eq!(inventory.board("dongle1").unwrap().usb, "BE6473473CF1");
        assert_eq!(inventory.board("wl55").unwrap().usb, "0039003141");
        assert_eq!(inventory.radio("lora").unwrap().usb, "A1B2");
        assert!(inventory.hosts().is_empty());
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
