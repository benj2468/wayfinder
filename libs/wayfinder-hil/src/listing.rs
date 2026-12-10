//! How the inventory resolves against what is attached: `hil list`.
//!
//! The question an operator asks first when a test fails or skips is "is the
//! part the inventory names actually there, and which `/dev` node and probe is
//! it?" This answers it per role, using the harness's own matching
//! ([`usb::match_device`], [`probe::resolve`]), so the listing and a test cannot
//! disagree about which device a role is. That is what `just hil-list`'s
//! pipeline of `probe-rs list`, `hil-devices` and a test run with
//! `--no-capture` approximated.
//!
//! The resolution is pure: [`resolve`] takes the enumerated devices and the
//! probe scan as values, and the `hil` binary does the I/O. Nothing here
//! contacts a node — a part that enumerates but does not answer is a test's
//! finding, not a listing's.
//!
//! A part that is absent is reported, never guessed at: an unmatched serial is
//! [`Status::Absent`] with the matcher's own reason, and two devices sharing a
//! serial are absent too, since picking one would be addressing by enumeration
//! order (design 21 §6.4).

use std::fmt;
use std::path::PathBuf;

use crate::inventory::Inventory;
use crate::probe;
use crate::probe::AttachedProbe;
use crate::usb;
use crate::usb::SerialDevice;

/// What `probe-rs list` produced, or why it produced nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeScan {
    /// The probes attached to this machine.
    Listed(Vec<AttachedProbe>),
    /// `probe-rs` could not be run or its output could not be read. Carried
    /// as a reason rather than as an empty list: an empty list would report
    /// every probe as unplugged while a permissions problem is the cause.
    Failed(String),
}

/// Whether one thing an entry names was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Found, at this location: a device node or a `probe-rs` selector.
    Found(String),
    /// Named by the inventory and not found, with the reason.
    Absent(String),
    /// Not checked by a listing, with what would check it.
    NotChecked(String),
}

/// One identifier an entry names (`usb`, `probe`, `address`) and its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The inventory field checked.
    pub field: &'static str,
    /// The value the inventory gives it.
    pub value: String,
    /// What was found for it.
    pub status: Status,
}

/// One inventory entry and what was found for each thing it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The role tests ask for.
    pub role: String,
    /// The table and kind, as the inventory writes them (`board nrf52840-dk`).
    pub kind: String,
    /// One check per identifier the entry names.
    pub checks: Vec<Check>,
}

/// How a whole inventory resolves against this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// The inventory file, or `None` when there was none.
    pub source: Option<PathBuf>,
    /// Every entry, boards first, then radios, then hosts, in file order.
    pub entries: Vec<Entry>,
    /// Serial devices no entry's `usb` names: a part plugged in and not yet in
    /// the inventory, or an inventory naming the wrong serial.
    pub unclaimed_devices: Vec<SerialDevice>,
    /// Probes no entry's `probe` names.
    pub unclaimed_probes: Vec<AttachedProbe>,
    /// Why `probe-rs list` produced nothing, when it failed.
    pub probe_scan_error: Option<String>,
}

impl Listing {
    /// Whether every part the inventory names was found.
    ///
    /// A host is not counted either way: a listing does not contact it. An
    /// empty inventory is complete — there is nothing it names to be absent.
    pub fn complete(&self) -> bool {
        true
    }
}

/// Resolve `inventory` against the attached serial `devices` and `probes`.
pub fn resolve(inventory: &Inventory, devices: &[SerialDevice], probes: &ProbeScan) -> Listing {
    let _ = (
        inventory,
        devices,
        probes,
        usb::match_device,
        probe::resolve,
    );
    Listing {
        source: None,
        entries: Vec::new(),
        unclaimed_devices: Vec::new(),
        unclaimed_probes: Vec::new(),
        probe_scan_error: None,
    }
}

impl fmt::Display for Listing {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const INVENTORY: &str = r#"
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "001050288335"
usb   = "F4CE3684A1B2"

[[board]]
role = "dongle"
kind = "nrf52840-dongle"
usb  = "D1A2B3C4D5E6"

[[radio]]
role         = "lora"
kind         = "rylr998"
usb          = "0001"
frequency_hz = 915000000

[[host]]
role     = "gateway"
address  = "10.77.0.10:7700"
deploy   = "root@10.77.0.10"
identity = "/var/lib/hil-rig/identity.seed"
"#;

    const PROBES: &str = "The following debug probes were found:\n\
        [0]: J-Link -- 1366:1061:001050288335 (J-Link)\n\
        [1]: STLINK-V3 -- 0483:3753:002F003D3532510B31333430 (ST-LINK)\n";

    fn inventory() -> Inventory {
        Inventory::parse(INVENTORY, Path::new("/rig/hil.toml")).unwrap()
    }

    fn device(node: &str, serial: &str) -> SerialDevice {
        SerialDevice {
            node: PathBuf::from(node),
            usb_serial: serial.to_string(),
        }
    }

    fn probes() -> ProbeScan {
        ProbeScan::Listed(probe::parse_list(PROBES))
    }

    fn entry<'a>(listing: &'a Listing, role: &str) -> &'a Entry {
        listing
            .entries
            .iter()
            .find(|e| e.role == role)
            .unwrap_or_else(|| panic!("no entry for {role}: {listing:?}"))
    }

    fn check<'a>(entry: &'a Entry, field: &str) -> &'a Status {
        &entry
            .checks
            .iter()
            .find(|c| c.field == field)
            .unwrap_or_else(|| panic!("{} has no {field} check: {entry:?}", entry.role))
            .status
    }

    /// Every part present: each role resolves to its node and selector, and
    /// the listing is complete.
    #[test]
    fn a_fully_attached_rig_resolves_every_role() {
        let devices = [
            device("/dev/ttyACM1", "F4CE3684A1B2"),
            device("/dev/ttyACM0", "D1A2B3C4D5E6"),
            device("/dev/ttyUSB0", "0001"),
        ];
        let listing = resolve(&inventory(), &devices, &probes());

        assert_eq!(listing.source, Some(PathBuf::from("/rig/hil.toml")));
        let roles: Vec<&str> = listing.entries.iter().map(|e| e.role.as_str()).collect();
        assert_eq!(roles, ["alpha", "dongle", "lora", "gateway"]);

        let alpha = entry(&listing, "alpha");
        assert_eq!(alpha.kind, "board nrf52840-dk");
        assert_eq!(
            check(alpha, "usb"),
            &Status::Found("/dev/ttyACM1".to_string())
        );
        assert_eq!(
            check(alpha, "probe"),
            &Status::Found("1366:1061:001050288335".to_string())
        );
        assert_eq!(
            check(entry(&listing, "dongle"), "usb"),
            &Status::Found("/dev/ttyACM0".to_string())
        );
        assert_eq!(
            check(entry(&listing, "lora"), "usb"),
            &Status::Found("/dev/ttyUSB0".to_string())
        );
        assert!(listing.complete(), "{listing:?}");
    }

    /// A dongle has no probe, so it gets no probe check: an absent check is
    /// not the same as a check that passed.
    #[test]
    fn a_board_without_a_probe_has_no_probe_check() {
        let listing = resolve(&inventory(), &[], &probes());
        let dongle = entry(&listing, "dongle");
        assert!(
            dongle.checks.iter().all(|c| c.field != "probe"),
            "{dongle:?}"
        );
    }

    /// An unplugged part is absent with the matcher's reason, which names
    /// the serials that *were* seen, and the listing is incomplete.
    #[test]
    fn an_unplugged_board_is_absent_with_what_was_seen() {
        let devices = [
            device("/dev/ttyACM0", "D1A2B3C4D5E6"),
            device("/dev/ttyUSB0", "0001"),
        ];
        let listing = resolve(&inventory(), &devices, &probes());

        let Status::Absent(reason) = check(entry(&listing, "alpha"), "usb") else {
            panic!("{listing:?}");
        };
        assert!(reason.contains("F4CE3684A1B2"), "{reason}");
        assert!(reason.contains("D1A2B3C4D5E6"), "{reason}");
        assert!(!listing.complete());
    }

    /// Two devices sharing a serial are absent, not the first of them:
    /// choosing one would be addressing by enumeration order.
    #[test]
    fn a_shared_serial_is_absent_not_the_first_match() {
        let devices = [
            device("/dev/ttyUSB0", "0001"),
            device("/dev/ttyUSB1", "0001"),
        ];
        let listing = resolve(&inventory(), &devices, &probes());

        let Status::Absent(reason) = check(entry(&listing, "lora"), "usb") else {
            panic!("{listing:?}");
        };
        assert!(reason.contains("/dev/ttyUSB0"), "{reason}");
        assert!(reason.contains("/dev/ttyUSB1"), "{reason}");
    }

    /// When `probe-rs` itself failed, a probed board's probe is absent *with
    /// that failure as the reason*, not with "no probe with serial …", which
    /// would send the operator to check a cable.
    #[test]
    fn a_failed_probe_scan_is_the_reason_a_probe_is_absent() {
        let scan = ProbeScan::Failed("`probe-rs list` exited 1: permission denied".into());
        let listing = resolve(&inventory(), &[], &scan);

        let Status::Absent(reason) = check(entry(&listing, "alpha"), "probe") else {
            panic!("{listing:?}");
        };
        assert!(reason.contains("permission denied"), "{reason}");
        assert_eq!(
            listing.probe_scan_error.as_deref(),
            Some("`probe-rs list` exited 1: permission denied")
        );
    }

    /// A host is listed with its address and not contacted, and does not
    /// count for or against completeness.
    #[test]
    fn a_host_is_listed_but_not_contacted() {
        let inventory = Inventory::parse(
            r#"
[[host]]
role     = "gateway"
address  = "10.77.0.10:7700"
deploy   = "root@10.77.0.10"
identity = "/var/lib/hil-rig/identity.seed"
"#,
            Path::new("/rig/hil.toml"),
        )
        .unwrap();
        let listing = resolve(&inventory, &[], &ProbeScan::Listed(Vec::new()));

        let gateway = entry(&listing, "gateway");
        assert_eq!(gateway.kind, "host");
        assert!(matches!(check(gateway, "address"), Status::NotChecked(_)));
        assert!(listing.complete(), "{listing:?}");
    }

    /// Devices and probes no entry names are listed, so a part plugged in
    /// but missing from the inventory — or named with a typo — is visible.
    #[test]
    fn devices_and_probes_no_entry_names_are_unclaimed() {
        let devices = [
            device("/dev/ttyACM0", "D1A2B3C4D5E6"),
            device("/dev/ttyACM2", "NEWBOARD"),
        ];
        let listing = resolve(&inventory(), &devices, &probes());

        assert_eq!(
            listing.unclaimed_devices,
            [device("/dev/ttyACM2", "NEWBOARD")]
        );
        let unclaimed: Vec<&str> = listing
            .unclaimed_probes
            .iter()
            .map(AttachedProbe::serial)
            .collect();
        assert_eq!(unclaimed, ["002F003D3532510B31333430"]);
    }

    /// The STLINK on a NUCLEO-WL55 is both the probe and the management
    /// port, under one serial: naming it as `usb` claims the device, and
    /// naming it as `probe` claims the probe.
    #[test]
    fn a_serial_shared_by_probe_and_port_claims_both() {
        let inventory = Inventory::parse(
            r#"
[[board]]
role  = "wl55"
kind  = "stm32wl55-nucleo"
probe = "002F003D3532510B31333430"
usb   = "002F003D3532510B31333430"
"#,
            Path::new("/rig/hil.toml"),
        )
        .unwrap();
        let devices = [device("/dev/ttyACM0", "002F003D3532510B31333430")];
        let listing = resolve(&inventory, &devices, &probes());

        assert!(listing.unclaimed_devices.is_empty(), "{listing:?}");
        let unclaimed: Vec<&str> = listing
            .unclaimed_probes
            .iter()
            .map(AttachedProbe::serial)
            .collect();
        assert_eq!(unclaimed, ["001050288335"]);
        assert!(listing.complete(), "{listing:?}");
    }

    /// No inventory: nothing to be absent, so complete, and every device is
    /// unclaimed. The rendering says there was no inventory and where one
    /// would be read from, as a skipped test does.
    #[test]
    fn no_inventory_is_complete_and_says_so() {
        let devices = [device("/dev/ttyACM0", "D1A2B3C4D5E6")];
        let listing = resolve(
            &Inventory::empty(),
            &devices,
            &ProbeScan::Listed(Vec::new()),
        );

        assert!(listing.entries.is_empty());
        assert_eq!(listing.unclaimed_devices.len(), 1);
        assert!(listing.complete());
        let text = listing.to_string();
        assert!(text.contains("no HIL inventory"), "{text}");
        assert!(
            text.contains(crate::inventory::INVENTORY_PATH_ENV),
            "{text}"
        );
    }

    /// The rendering names each role, where it was found or why it was not,
    /// and the unclaimed parts.
    #[test]
    fn the_rendering_names_roles_locations_and_reasons() {
        let devices = [
            device("/dev/ttyACM0", "D1A2B3C4D5E6"),
            device("/dev/ttyACM2", "NEWBOARD"),
        ];
        let text = resolve(&inventory(), &devices, &probes()).to_string();

        for needle in [
            "/rig/hil.toml",
            "alpha",
            "board nrf52840-dk",
            "1366:1061:001050288335",
            "F4CE3684A1B2",
            "dongle",
            "/dev/ttyACM0",
            "gateway",
            "10.77.0.10:7700",
            "/dev/ttyACM2",
            "NEWBOARD",
            "002F003D3532510B31333430",
        ] {
            assert!(text.contains(needle), "{needle:?} missing from:\n{text}");
        }
    }
}
