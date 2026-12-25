//! The board inventory: which physical parts are attached to this machine, and
//! which test role each one plays.
//!
//! Two rules shape this module, both from design 21 §4.3, and both are about
//! keeping a hardware harness alive on machines that have no hardware:
//!
//! - **A role a test asks for and the inventory does not name is a
//!   [`Missing`] — a skip with a stated reason, never a failure.** `just hil`
//!   on a laptop with nothing plugged in must exit clean, or the harness gets
//!   disabled within a week.
//! - **A malformed inventory is an [`InventoryError`] — a failure, never a
//!   skip.** The distinction between "no boards here" and "this config is
//!   broken" is the one that decides whether a silent no-op is correct, so the
//!   two never share a type.
//!
//! Tests name *roles*, never device paths. Which physical part plays a role
//! stays in one file, which is what lets the same tests run on a desk and on a
//! self-hosted runner.

use std::collections::BTreeSet;
use std::path::Path;
use std::path::PathBuf;

use serde::Deserialize;

/// The inventory *filename* searched for in the working directory and every
/// ancestor, when `WAYFINDER_HIL_CONFIG` is unset.
pub const DEFAULT_INVENTORY_PATH: &str = "hil.toml";

/// The environment variable naming an inventory file, overriding
/// [`DEFAULT_INVENTORY_PATH`].
pub const INVENTORY_PATH_ENV: &str = "WAYFINDER_HIL_CONFIG";

/// What kind of part a board is, which decides how it is flashed and reset.
///
/// The distinction is not cosmetic: a DK has an onboard J-Link and is
/// programmed and reset through it, while a dongle has no probe at all and is
/// reached only by DFU over USB, with "reset" meaning a re-enumeration.
///
/// The set is closed on purpose — an unknown `kind` is a parse error rather
/// than a board the harness cannot drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum BoardKind {
    /// nRF52840 DK (PCA10056): onboard J-Link, flashed with `probe-rs`.
    #[serde(rename = "nrf52840-dk")]
    Nrf52840Dk,
    /// nRF52840 dongle (PCA10059): no probe, flashed by DFU with `nrfutil`.
    #[serde(rename = "nrf52840-dongle")]
    Nrf52840Dongle,
    /// NUCLEO-WL55JC (STM32WL55JC): onboard STLINK-V3E, flashed with
    /// `probe-rs`.
    ///
    /// Unlike the nRF DK, **this board's probe and its management port are one
    /// USB device** — the STLINK-V3E presents the debug interface and the VCP
    /// together — so its `probe` and `usb` serials are the same string. That is
    /// correct, not a copy-paste mistake; see
    /// `a_probe_and_management_port_may_share_one_serial`.
    ///
    /// Dual-core, and the harness drives the **CM4** only: the CM0+ is never
    /// released, which is also what lets the firmware claim all 64 KiB of SRAM
    /// (design 25 §4.8).
    #[serde(rename = "stm32wl55-nucleo")]
    Stm32wl55Nucleo,
    /// An ESP32-S3 cabled by its **native USB port** (`303a:1001`), whose
    /// on-die USB-Serial-JTAG is both the probe `probe-rs` drives and the
    /// management port. Like the WL55's STLINK, one USB device carries both,
    /// so `probe` and `usb` are the same serial: the chip's MAC, colons and
    /// all (`C4:9E:7E:12:B8:08`).
    ///
    /// Not the dev board's other USB socket, which is a USB-UART bridge to
    /// UART0 and carries only `esp-backtrace`: the management API is not
    /// there.
    ///
    /// The harness resets it through the probe, but does not write it yet:
    /// see [`flash::unwritable`](crate::flash::unwritable) and wf-360.
    #[serde(rename = "esp32s3")]
    Esp32s3,
    /// An ESP32-C6 cabled by its native USB port: the S3's shape on a RISC-V
    /// core. The same on-die USB-Serial-JTAG under the same `303a:1001`, so
    /// `probe` and `usb` are again one serial, the chip's MAC
    /// (`AC:EB:E6:0B:AA:2C` on the rig).
    ///
    /// Its own kind rather than the S3's because [`chip`](Self::chip) is what
    /// `probe-rs` picks a core and a flash algorithm by. Not written yet, for
    /// the S3's reason ([`flash::unwritable`](crate::flash::unwritable)).
    #[serde(rename = "esp32c6")]
    Esp32c6,
    /// The original ESP32 (Xtensa LX6), which has **no USB peripheral and no
    /// probe**: a dev board's USB socket is a CP2102/CH340 bridge to UART0,
    /// and the management API rides that UART. So it is the dongle's shape: a
    /// management port and no `probe`, its `usb` the bridge's serial.
    ///
    /// Mind that serial: a CP2102 ships as `0001`, shared by every such
    /// bridge (the rig's RYLR998 is one), so an ESP32 behind one is told
    /// apart only while it is the only one attached. Not written yet
    /// ([`flash::unwritable`](crate::flash::unwritable)).
    #[serde(rename = "esp32")]
    Esp32,
}

impl BoardKind {
    /// Every kind, so a check over "each board the rig could hold" cannot
    /// miss one. `every_kind_is_in_all` keeps it in step with the enum.
    pub const ALL: [BoardKind; 6] = [
        BoardKind::Nrf52840Dk,
        BoardKind::Nrf52840Dongle,
        BoardKind::Stm32wl55Nucleo,
        BoardKind::Esp32s3,
        BoardKind::Esp32c6,
        BoardKind::Esp32,
    ];

    /// The name `hil.toml` spells this kind with (its `kind = "…"` value).
    ///
    /// For skip lines, so what an operator reads can be pasted back into the
    /// file. Matched exhaustively, like [`chip`](Self::chip).
    pub fn name(self) -> &'static str {
        match self {
            BoardKind::Nrf52840Dk => "nrf52840-dk",
            BoardKind::Nrf52840Dongle => "nrf52840-dongle",
            BoardKind::Stm32wl55Nucleo => "stm32wl55-nucleo",
            BoardKind::Esp32s3 => "esp32s3",
            BoardKind::Esp32c6 => "esp32c6",
            BoardKind::Esp32 => "esp32",
        }
    }

    /// Whether a part of this kind is reached through a debug probe.
    ///
    /// Governs both halves of what a harness can do with it: only a probed
    /// board can be flashed by `probe-rs`, reset on demand, or run the
    /// on-target tests of design 21's Tier A.
    ///
    /// Having a probe is not the same as the rig being able to write the
    /// part: the ESP32-S3 and C6 have one and are not written yet
    /// ([`flash::unwritable`](crate::flash::unwritable)).
    pub fn has_probe(self) -> bool {
        match self {
            BoardKind::Nrf52840Dk
            | BoardKind::Stm32wl55Nucleo
            | BoardKind::Esp32s3
            | BoardKind::Esp32c6 => true,
            BoardKind::Nrf52840Dongle | BoardKind::Esp32 => false,
        }
    }

    /// Whether the firmware this harness runs on a part of this kind serves
    /// the management API, so a test can attach it and ask what it is.
    ///
    /// False for the WL55: its relay firmware does not link the management
    /// port, which does not fit in its flash yet (design 25 §9, #75). Its
    /// `usb` serial still finds the STLINK's VCP, but nothing answers there,
    /// so attaching it is a rig fault manufactured by the harness. A test that
    /// needs to ask a board over the management API **skips** a board of this
    /// kind, saying so, rather than passing over it.
    ///
    /// Per kind rather than per inventory entry because it follows the board's
    /// binary, not its wiring. When the WL55's port fits, this flips with it.
    pub fn has_management_port(self) -> bool {
        match self {
            BoardKind::Nrf52840Dk
            | BoardKind::Nrf52840Dongle
            | BoardKind::Esp32s3
            | BoardKind::Esp32c6
            | BoardKind::Esp32 => true,
            BoardKind::Stm32wl55Nucleo => false,
        }
    }

    /// The `probe-rs --chip` argument for this part.
    ///
    /// Matched exhaustively rather than with a fallback, so adding a part
    /// forces a decision here instead of silently inheriting another chip's
    /// flash algorithm.
    pub fn chip(self) -> &'static str {
        match self {
            BoardKind::Nrf52840Dk | BoardKind::Nrf52840Dongle => "nRF52840_xxAA",
            // `probe-rs chip list` names the 256 KiB / 64 KiB dual-core part
            // this way; the `Ix` suffix is the package, which the flash
            // algorithm needs.
            BoardKind::Stm32wl55Nucleo => "STM32WL55JCIx",
            BoardKind::Esp32s3 => "esp32s3",
            BoardKind::Esp32c6 => "esp32c6",
            BoardKind::Esp32 => "esp32",
        }
    }

    /// An Intel HEX file that blanks the page this board's bootloader keeps its
    /// swap state in, or `None` for a board that has no such bootloader.
    ///
    /// Blank reads as "boot the application in ACTIVE" (design 31 §3.6). The
    /// file writes 16 bytes of the page; the probe erases all of it first.
    pub fn blank_boot_state(self) -> Option<&'static str> {
        match self {
            BoardKind::Nrf52840Dk => {
                Some(include_str!("../fixtures/nrf52840-blank-boot-state.hex"))
            }
            BoardKind::Nrf52840Dongle
            | BoardKind::Stm32wl55Nucleo
            | BoardKind::Esp32s3
            | BoardKind::Esp32c6
            | BoardKind::Esp32 => None,
        }
    }

    /// The register reporting which memory this part booted from, for a part
    /// that can boot its ROM bootloader *by accident* after a flash.
    ///
    /// An STM32 samples at power-on whether its flash is blank and, if so,
    /// maps the ROM bootloader at `0`; a system reset does not re-sample. So a
    /// board erased, power-cycled and then flashed keeps booting the bootloader
    /// through every reset — the image is correct and never runs. `SYSCFG_MEMRMP`
    /// is set by hardware from that decision, so it is reliable immediately
    /// after reset, where `VTOR` is written by the bootloader some time later.
    pub fn boot_remap_register(self) -> Option<u32> {
        match self {
            BoardKind::Nrf52840Dk
            | BoardKind::Nrf52840Dongle
            | BoardKind::Esp32s3
            | BoardKind::Esp32c6
            | BoardKind::Esp32 => None,
            BoardKind::Stm32wl55Nucleo => Some(0x4001_0000),
        }
    }
}

/// One attached board, as the inventory describes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardSpec {
    /// The name tests ask for (`rig.board("alpha")`).
    pub role: String,
    /// What kind of part it is.
    pub kind: BoardKind,
    /// The debug probe's serial number, for a part that has one.
    ///
    /// Addressed by serial and never by enumeration order: device nodes and
    /// probe indices reorder between plugs and across a reset, and a rig that
    /// indexes them is a rig that fails on the day a second board is attached.
    #[serde(default)]
    pub probe: Option<String>,
    /// The USB serial number of the device exposing the management port, used
    /// to find its `/dev/ttyACM*` node.
    pub usb: String,
    /// The switched hub port this board is powered from, for a rig that can
    /// cut its power (design 43 §4.5).
    ///
    /// Absent means the harness cannot power-cycle this board, and a test that
    /// needs a power cut **skips** on it rather than resetting instead: a
    /// reset is a different experiment (design 21 §6.2).
    #[serde(default)]
    pub power: Option<PowerSpec>,
}

/// Where a board's power comes from: one port of a hub `uhubctl` can switch.
///
/// The port must be the board's *only* source of power. A DK has two USB
/// connectors and runs from either, so on a DK this cuts nothing unless every
/// cable that can power it goes through this port.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerSpec {
    /// The hub's `uhubctl` location (`1-1.4`), copied from `uhubctl`'s own
    /// listing rather than derived: a 7-port hub is usually two 4-port chips
    /// chained inside, and shows up as two locations.
    pub hub: String,
    /// The port on that hub the board is plugged into, numbered from 1 as
    /// `uhubctl` numbers them.
    pub port: u8,
}

impl PowerSpec {
    /// Why this is not a port `uhubctl` can switch, or `None` if it is.
    fn fault(&self) -> Option<String> {
        if self.port == 0 {
            return Some("`port` is 0, and uhubctl numbers ports from 1".to_string());
        }
        if !is_uhubctl_location(&self.hub) {
            return Some(format!(
                "`hub` {:?} is not a uhubctl location such as \"1-1.4\" -- copy it from `uhubctl`'s listing",
                self.hub
            ));
        }
        None
    }
}

/// Whether `hub` is a `uhubctl -l` location: a bus number, optionally followed
/// by `-` and a dot-separated chain of port numbers (`1`, `1-1`, `2-1.4.3`).
///
/// Strict on purpose. An empty location is "every hub" to uhubctl, and anything
/// starting with `-` would be read as a flag; neither may reach a command line.
fn is_uhubctl_location(hub: &str) -> bool {
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match hub.split_once('-') {
        None => number(hub),
        Some((bus, chain)) => number(bus) && chain.split('.').all(number),
    }
}

/// What kind of radio module a [`RadioSpec`] is.
///
/// A radio module is not a board: it runs its vendor's firmware rather than
/// ours, has no probe and no management API, and a test drives it over its own
/// serial protocol. It is in the inventory so a test can find it by role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum RadioKind {
    /// A REYAX RYLR998 LoRa module, on an AT-command UART behind a USB-serial
    /// adapter.
    #[serde(rename = "rylr998")]
    Rylr998,
}

impl RadioKind {
    /// The name `hil.toml` spells this kind with (its `kind = "…"` value),
    /// as [`BoardKind::name`] is for a board.
    pub fn name(self) -> &'static str {
        match self {
            RadioKind::Rylr998 => "rylr998",
        }
    }
}

/// One attached radio module, as the inventory describes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadioSpec {
    /// The name tests ask for (`rig.radio("lora")`). Unique across boards and
    /// radios alike.
    pub role: String,
    /// What kind of module it is.
    pub kind: RadioKind,
    /// The USB serial number of the adapter it sits behind, used to find its
    /// `/dev/ttyUSB*` (or `/dev/ttyACM*`) node.
    pub usb: String,
    /// The carrier frequency, in Hz, every radio test on this rig uses.
    ///
    /// **Required, with no default**: which band is licence-free depends on
    /// where the rig is, so only the operator can say. Tests both configure the
    /// module and build the board's firmware at this value.
    pub frequency_hz: u32,
}

/// One Linux node reached over the network, as the inventory describes it
/// (design 43 §4.6).
///
/// Not a board: it has no probe and no USB serial, and its management API is
/// the TLS listener `wayfinder-tap` serves rather than a serial port. A test
/// asks for it by role exactly as it asks for a board.
///
/// **Nothing secret lives in this table.** `identity` and `cert` are *paths* to
/// the rig's client credential, provisioned onto the rig and never committed
/// (design 21 §7.2); `node_key` is a public key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSpec {
    /// The name tests ask for. Unique across boards, radios and hosts alike.
    pub role: String,
    /// The node's management API, as `host:port`. Checked to be one when the
    /// inventory loads, so a typo names the config line rather than surfacing
    /// as a connect failure mid-test.
    pub address: String,
    /// The SSH destination the binary under test is installed through
    /// (`user@host`). Parsed now so a `[[host]]` written for the deploy step
    /// loads today; nothing in the harness uses it yet.
    pub deploy: String,
    /// Path to the 32-byte Ed25519 seed the rig authenticates to the node
    /// with. Read at attach time, never at load time, so an inventory naming a
    /// credential this machine lacks still loads and its *board* tests run.
    pub identity: PathBuf,
    /// Path to the membership certificate presented with `identity`. Absent,
    /// the rig presents none, which a node admits only when `identity` is the
    /// node's own seed (the self-key tier).
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// The node's Ed25519 public key, 64 hex digits, pinned in the TLS
    /// handshake. Absent, the pin is `identity`'s own public key — right only
    /// when the rig holds the node's own seed.
    #[serde(default)]
    pub node_key: Option<String>,
}

/// The set of boards attached to this machine.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    boards: Vec<BoardSpec>,
    radios: Vec<RadioSpec>,
    hosts: Vec<HostSpec>,
    /// Where the inventory was read from, so a [`Missing`] can say what was
    /// consulted. `None` when no file existed.
    source: Option<PathBuf>,
}

/// A genuine fault in the inventory: the operator meant to describe boards and
/// the description does not make sense.
///
/// Never returned for an *absent* inventory — see the module docs.
#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    /// The file exists and could not be read.
    #[error("reading the HIL inventory at {path}")]
    Read {
        /// The path that could not be read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file exists and is not valid TOML, or does not match the schema.
    #[error("parsing the HIL inventory at {path}")]
    Parse {
        /// The path that could not be parsed.
        path: PathBuf,
        /// The underlying deserialization error.
        #[source]
        source: toml::de::Error,
    },
    /// Two entries claim the same role, so `board(role)` has no single answer.
    #[error("the HIL inventory names the role {role:?} more than once")]
    DuplicateRole {
        /// The role named twice.
        role: String,
    },
    /// An entry names an empty `usb` serial, which would match any device
    /// reporting a blank `iSerialNumber` rather than one board.
    #[error("the HIL inventory's role {role:?} has an empty `usb` serial")]
    EmptyUsbSerial {
        /// The role with no USB serial.
        role: String,
    },
    /// A part that is reached through a probe has no probe serial, so nothing
    /// can flash or reset it. Caught at load time because failing here names
    /// the config line, where failing at flash time names a `probe-rs` exit
    /// code.
    #[error("the HIL inventory's role {role:?} is a {kind:?}, which needs a `probe` serial")]
    ProbeRequired {
        /// The role missing a probe serial.
        role: String,
        /// The kind that requires one.
        kind: BoardKind,
    },
    /// A board's `power` table names a port `uhubctl` cannot switch.
    #[error("the HIL inventory's role {role:?} has a bad `power` table: {reason}")]
    BadPower {
        /// The board role with the bad table.
        role: String,
        /// What is wrong with it.
        reason: String,
    },
    /// Two boards name the same switched port, so cycling either would cut
    /// power to both.
    #[error(
        "the HIL inventory's roles {other:?} and {role:?} are both powered from port {port} of hub {hub:?}"
    )]
    SharedPowerPort {
        /// The later of the two roles.
        role: String,
        /// The role that named the port first.
        other: String,
        /// The hub location both name.
        hub: String,
        /// The port both name.
        port: u8,
    },
    /// A `[[host]]`'s `address` is not a `host:port`.
    #[error("the HIL inventory's role {role:?} has an address {address:?} that is not host:port")]
    BadAddress {
        /// The host role with the bad address.
        role: String,
        /// The address as written.
        address: String,
    },
    /// A `[[host]]`'s `node_key` is not 32 bytes of hex, so it pins nothing.
    #[error("the HIL inventory's role {role:?} has a `node_key` that is not 64 hex digits")]
    BadNodeKey {
        /// The host role with the bad key.
        role: String,
    },
}

/// Why a role a test asked for is not available.
///
/// Deliberately not an [`InventoryError`]: a test that receives this **skips**,
/// and says why. Keeping the two apart is what lets `just hil` be a clean no-op
/// on a machine with no boards while still failing loudly on a broken file.
/// **Deliberately not an [`Error`](std::error::Error).** That is not an
/// oversight: without the trait there is no `From<Missing> for anyhow::Error`,
/// so `inventory.board(role)?` inside an `anyhow::Result` function does not
/// compile, and a skip cannot be propagated as a failure by reflex. The rule is
/// enforced by the trait system rather than by convention — do not add
/// `#[derive(thiserror::Error)]` here for a nicer message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The role that was asked for.
    pub role: String,
    /// The roles the inventory does name, for the skip message.
    pub known: BTreeSet<String>,
    /// The file consulted, or `None` if there was no inventory at all.
    pub source: Option<PathBuf>,
    /// The capability the named board lacks, when the role *is* in the
    /// inventory but cannot do what the test asked of it. `None` is the
    /// ordinary case: no entry plays the role at all.
    pub lacks: Option<Capability>,
}

/// Something a test can need from a board beyond its being attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// A switched hub port the harness can cut its power with (design 43
    /// §4.5), named by the board's `power` table.
    Power,
}

impl std::fmt::Display for Missing {
    /// The skip line a test prints. Names the role, what was consulted, and
    /// what *is* attached — an operator reading "skipped" needs to know
    /// whether to plug something in or fix a name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.source {
            None => write!(
                f,
                "no HIL inventory (set {} or create {}), so no board plays the role {:?}",
                INVENTORY_PATH_ENV, DEFAULT_INVENTORY_PATH, self.role
            ),
            Some(path) if self.lacks == Some(Capability::Power) => write!(
                f,
                "{} gives the role {:?} no `power` table, so the harness cannot cut its power \
                 (a reset is not a substitute; design 21 §6.2)",
                path.display(),
                self.role
            ),
            Some(path) => {
                write!(
                    f,
                    "{} names no board for the role {:?}",
                    path.display(),
                    self.role
                )?;
                if self.known.is_empty() {
                    write!(f, " (it names no boards at all)")
                } else {
                    let known: Vec<&str> = self.known.iter().map(String::as_str).collect();
                    write!(f, " (it names: {})", known.join(", "))
                }
            }
        }
    }
}

/// Why the inventory has no board of any of the kinds a test can run on.
///
/// The kind-shaped twin of [`Missing`], for a test that needs a part rather
/// than a particular board: the management-attach fault (#106) reproduces on
/// any nRF52840, and the rack's only one is a dongle, not the bench's `alpha`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingKind {
    /// The kinds that were asked for, any one of which would do.
    pub kinds: Vec<BoardKind>,
    /// The boards the inventory does name, with their kinds, for the skip
    /// message.
    pub known: Vec<(String, BoardKind)>,
    /// The file consulted, or `None` if there was no inventory at all.
    pub source: Option<PathBuf>,
}

impl std::fmt::Display for MissingKind {
    /// The skip line a test prints: the kinds it could have run on, what was
    /// consulted, and what is attached, each kind spelled as `hil.toml`
    /// spells it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kinds: Vec<&str> = self.kinds.iter().map(|k| k.name()).collect();
        let kinds = kinds.join(" or ");
        match &self.source {
            None => write!(
                f,
                "no HIL inventory (set {} or create {}), so there is no board of kind {kinds}",
                INVENTORY_PATH_ENV, DEFAULT_INVENTORY_PATH,
            ),
            Some(path) => {
                write!(f, "{} names no board of kind {kinds}", path.display())?;
                if self.known.is_empty() {
                    write!(f, " (it names no boards at all)")
                } else {
                    let known: Vec<String> = self
                        .known
                        .iter()
                        .map(|(role, kind)| format!("{role} ({})", kind.name()))
                        .collect();
                    write!(f, " (it names: {})", known.join(", "))
                }
            }
        }
    }
}

/// The `hil.toml` schema: `[[board]]`, `[[radio]]` and `[[host]]` tables.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryFile {
    #[serde(default)]
    board: Vec<BoardSpec>,
    #[serde(default)]
    radio: Vec<RadioSpec>,
    #[serde(default)]
    host: Vec<HostSpec>,
}

impl Inventory {
    /// Load the file `WAYFINDER_HIL_CONFIG` names, or search the working
    /// directory and its ancestors for [`DEFAULT_INVENTORY_PATH`].
    ///
    /// An absent file is an **empty inventory**, not an error: it is the
    /// ordinary state of a machine with no boards attached, and every test then
    /// skips with a reason.
    pub fn load() -> Result<Inventory, InventoryError> {
        if let Some(named) = std::env::var_os(INVENTORY_PATH_ENV) {
            // Named explicitly: used as given, never searched for. An operator
            // who points at a file and gets a *different* one has been lied to.
            //
            // And an absence here is a **failure**, unlike the default path.
            // Absent-is-empty exists for the developer laptop that never meant
            // to have boards; someone who set this variable has stated intent,
            // and rounding their typo to "no boards attached" hands them a
            // green run on a bench with hardware plugged in — then tells them
            // to set the variable they just set.
            let path = PathBuf::from(named);
            if path.as_os_str().is_empty() {
                return Err(InventoryError::Read {
                    path,
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{INVENTORY_PATH_ENV} is set but empty"),
                    ),
                });
            }
            return Inventory::require_from(&path);
        }
        let from = std::env::current_dir().map_err(|source| InventoryError::Read {
            path: PathBuf::from("."),
            source,
        })?;
        Inventory::discover_from(&from)
    }

    /// Search `start` and its ancestors for [`DEFAULT_INVENTORY_PATH`], and
    /// load the first one found.
    ///
    /// Upward rather than relative to the working directory, because the
    /// working directory is not something a test controls: cargo runs one with
    /// its cwd at the *package* root, so a bare `hil.toml` resolved there
    /// misses the workspace-root file entirely — and the symptom is every test
    /// skipping as though no boards were attached, which is indistinguishable
    /// from the state the skip is designed for. This is how cargo finds
    /// `Cargo.toml` and git finds `.git`.
    ///
    /// No ancestor having one is an empty inventory, per
    /// [`load_from`](Self::load_from)'s rule.
    pub(crate) fn discover_from(start: &Path) -> Result<Inventory, InventoryError> {
        for dir in start.ancestors() {
            let candidate = dir.join(DEFAULT_INVENTORY_PATH);
            // `Path::is_file` is `metadata(..).map(..).unwrap_or(false)`, so it
            // reports EACCES, ELOOP and EIO identically to "not here" and the
            // walk sails past a file that exists and cannot be read — a
            // permission problem on a shared bench then reads as "no boards".
            // Stat explicitly so only a real absence continues the search.
            match std::fs::metadata(&candidate) {
                Ok(m) if m.is_file() => return Inventory::require_from(&candidate),
                Ok(_) => {
                    return Err(InventoryError::Read {
                        path: candidate,
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "not a regular file",
                        ),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(InventoryError::Read {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        Ok(Inventory::empty())
    }

    /// Load a file that is required to exist: every I/O failure, absence
    /// included, is an [`InventoryError`].
    ///
    /// The counterpart to [`load_from`](Self::load_from)'s absent-is-empty
    /// rule, for the paths where absence is a misconfiguration rather than the
    /// ordinary state of a machine with no boards.
    pub(crate) fn require_from(path: &Path) -> Result<Inventory, InventoryError> {
        let text = std::fs::read_to_string(path).map_err(|source| InventoryError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Inventory::parse(&text, path)
    }

    /// Parse an inventory from TOML text already read from `path`.
    ///
    /// Separate from [`load_from`](Self::load_from) so the schema, the
    /// duplicate-role check and the probe check are testable without a
    /// filesystem.
    pub fn parse(text: &str, path: &Path) -> Result<Inventory, InventoryError> {
        let file: InventoryFile = toml::from_str(text).map_err(|source| InventoryError::Parse {
            path: path.to_path_buf(),
            source,
        })?;

        let mut seen = BTreeSet::new();
        let mut ports: Vec<(&PowerSpec, &str)> = Vec::new();
        for board in &file.board {
            if !seen.insert(board.role.clone()) {
                return Err(InventoryError::DuplicateRole {
                    role: board.role.clone(),
                });
            }
            // An empty serial matches a device whose `iSerialNumber` is blank,
            // which is a different board every time it is plugged in. Refused
            // here so the mistake names the config line.
            if board.usb.trim().is_empty() {
                return Err(InventoryError::EmptyUsbSerial {
                    role: board.role.clone(),
                });
            }
            if board.kind.has_probe() && board.probe.is_none() {
                return Err(InventoryError::ProbeRequired {
                    role: board.role.clone(),
                    kind: board.kind,
                });
            }
            if let Some(power) = &board.power {
                if let Some(reason) = power.fault() {
                    return Err(InventoryError::BadPower {
                        role: board.role.clone(),
                        reason,
                    });
                }
                if let Some((_, other)) = ports.iter().find(|(p, _)| *p == power) {
                    return Err(InventoryError::SharedPowerPort {
                        role: board.role.clone(),
                        other: other.to_string(),
                        hub: power.hub.clone(),
                        port: power.port,
                    });
                }
                ports.push((power, &board.role));
            }
        }
        // The same checks for radios, and into the same `seen`: one role names
        // one device, whichever table it is in.
        for radio in &file.radio {
            if !seen.insert(radio.role.clone()) {
                return Err(InventoryError::DuplicateRole {
                    role: radio.role.clone(),
                });
            }
            if radio.usb.trim().is_empty() {
                return Err(InventoryError::EmptyUsbSerial {
                    role: radio.role.clone(),
                });
            }
        }

        // And for hosts. Only the shape of what the harness will use is checked
        // here; the credential files are read at attach time, so a rig missing
        // one still runs its board tests.
        for host in &file.host {
            if !seen.insert(host.role.clone()) {
                return Err(InventoryError::DuplicateRole {
                    role: host.role.clone(),
                });
            }
            if host.address.parse::<wayfinder_client::NodeAddr>().is_err() {
                return Err(InventoryError::BadAddress {
                    role: host.role.clone(),
                    address: host.address.clone(),
                });
            }
            if let Some(key) = &host.node_key
                && wayfinder_client::parse_key32(key).is_err()
            {
                return Err(InventoryError::BadNodeKey {
                    role: host.role.clone(),
                });
            }
        }

        Ok(Inventory {
            boards: file.board,
            radios: file.radio,
            hosts: file.host,
            source: Some(path.to_path_buf()),
        })
    }

    /// An inventory naming no boards, as if no file existed.
    pub fn empty() -> Inventory {
        Inventory {
            boards: Vec::new(),
            radios: Vec::new(),
            hosts: Vec::new(),
            source: None,
        }
    }

    /// The board playing `role`, or why there is none.
    pub fn board(&self, role: &str) -> Result<&BoardSpec, Missing> {
        self.boards
            .iter()
            .find(|b| b.role == role)
            .ok_or_else(|| Missing {
                role: role.to_string(),
                known: self.boards.iter().map(|b| b.role.clone()).collect(),
                source: self.source.clone(),
                lacks: None,
            })
    }

    /// Every board of any of `kinds`, in file order, or why there is none.
    ///
    /// For a test that holds of a *part* rather than of a role: it runs on
    /// each board it can, so the rack and a bench both exercise it, where a
    /// fixed role would skip on whichever of the two names its board
    /// differently.
    pub fn boards_of_kind(&self, kinds: &[BoardKind]) -> Result<Vec<&BoardSpec>, MissingKind> {
        let found: Vec<&BoardSpec> = self
            .boards
            .iter()
            .filter(|b| kinds.contains(&b.kind))
            .collect();
        if found.is_empty() {
            return Err(MissingKind {
                kinds: kinds.to_vec(),
                known: self
                    .boards
                    .iter()
                    .map(|b| (b.role.clone(), b.kind))
                    .collect(),
                source: self.source.clone(),
            });
        }
        Ok(found)
    }

    /// The board playing `role` and the switched port that powers it, or why
    /// there is none.
    ///
    /// A board without a `power` table is a [`Missing`] that says so
    /// ([`Capability::Power`]), never the board on its own: a caller that
    /// asked for power must not be handed something it can only reset.
    pub fn powered_board(&self, role: &str) -> Result<(&BoardSpec, &PowerSpec), Missing> {
        let board = self.board(role)?;
        match &board.power {
            Some(power) => Ok((board, power)),
            None => Err(Missing {
                role: role.to_string(),
                known: self.boards.iter().map(|b| b.role.clone()).collect(),
                source: self.source.clone(),
                lacks: Some(Capability::Power),
            }),
        }
    }

    /// Every board the inventory names, in file order.
    pub fn boards(&self) -> &[BoardSpec] {
        &self.boards
    }

    /// The radio module playing `role`, or why there is none.
    pub fn radio(&self, role: &str) -> Result<&RadioSpec, Missing> {
        self.radios
            .iter()
            .find(|r| r.role == role)
            .ok_or_else(|| Missing {
                role: role.to_string(),
                known: self.radios.iter().map(|r| r.role.clone()).collect(),
                source: self.source.clone(),
                lacks: None,
            })
    }

    /// Every radio module the inventory names, in file order.
    pub fn radios(&self) -> &[RadioSpec] {
        &self.radios
    }

    /// The Linux host playing `role`, or why there is none.
    pub fn host(&self, role: &str) -> Result<&HostSpec, Missing> {
        self.hosts
            .iter()
            .find(|h| h.role == role)
            .ok_or_else(|| Missing {
                role: role.to_string(),
                known: self.hosts.iter().map(|h| h.role.clone()).collect(),
                source: self.source.clone(),
                lacks: None,
            })
    }

    /// Every Linux host the inventory names, in file order.
    pub fn hosts(&self) -> &[HostSpec] {
        &self.hosts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An inventory naming one DK and one dongle — the rig design 21 §10 takes
    /// as the floor.
    const TWO_BOARDS: &str = r#"
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "001050288335"
usb   = "F4CE3684A1B2"

[[board]]
role = "dongle"
kind = "nrf52840-dongle"
usb  = "CD1F4A0099EE"
"#;

    fn parse(text: &str) -> Result<Inventory, InventoryError> {
        Inventory::parse(text, Path::new("hil.toml"))
    }

    /// A WL55 and the RYLR998 that talks to it: one board, one radio module.
    const WL55_AND_RADIO: &str = r#"
[[board]]
role  = "wl55"
kind  = "stm32wl55-nucleo"
probe = "003900314142500E20353451"
usb   = "003900314142500E20353451"

[[radio]]
role         = "lora"
kind         = "rylr998"
usb          = "0001"
frequency_hz = 915000000
"#;

    /// A radio module is not a board — it has no firmware of ours, no probe and
    /// no management API — so it is its own table, looked up by role the same
    /// way.
    #[test]
    fn a_named_radio_resolves_to_its_module() {
        let inv = parse(WL55_AND_RADIO).unwrap();

        let radio = inv.radio("lora").unwrap();
        assert_eq!(radio.kind, RadioKind::Rylr998);
        assert_eq!(radio.usb, "0001");
        assert_eq!(radio.frequency_hz, 915_000_000);

        assert_eq!(inv.radios().len(), 1);
        assert_eq!(inv.boards().len(), 1, "a radio is not counted as a board");
    }

    /// Radios and boards are looked up separately: asking for a board by a
    /// radio's role is a skip, not a radio dressed up as a board.
    #[test]
    fn a_radio_role_is_not_a_board_role() {
        let inv = parse(WL55_AND_RADIO).unwrap();
        assert!(inv.board("lora").is_err());
        assert!(inv.radio("wl55").is_err());
    }

    /// An absent radio is a skip that names what the file does carry, exactly
    /// like an absent board.
    #[test]
    fn an_unknown_radio_is_a_skip_that_names_what_is_attached() {
        let inv = parse(WL55_AND_RADIO).unwrap();
        let missing = inv.radio("sx1262").unwrap_err();
        assert_eq!(missing.role, "sx1262");
        assert!(missing.known.contains("lora"), "{missing}");
    }

    /// **No default band.** Which frequencies are licence-free depends on where
    /// the rig is, and a default would put some operator's radio outside their
    /// band without a word — a RYLR998 and a WL55 both transmit as soon as a
    /// test asks them to. So the inventory has to say.
    #[test]
    fn a_radio_without_a_frequency_is_refused() {
        let text = r#"
[[radio]]
role = "lora"
kind = "rylr998"
usb  = "0001"
"#;
        assert!(matches!(parse(text), Err(InventoryError::Parse { .. })));
    }

    /// The NanoPi on the rig's DUT segment, beside a DK (design 43 §4.6).
    const BOARD_AND_HOST: &str = r#"
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "001050288335"
usb   = "F4CE3684A1B2"

[[host]]
role     = "gateway"
address  = "10.77.0.10:7700"
deploy   = "root@10.77.0.10"
identity = "/var/lib/hil-rig/identity.seed"
node_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
"#;

    /// A `[[host]]` resolves by role, and is a host rather than a board: asking
    /// for it as a board is a skip, as asking for a radio as a board is.
    #[test]
    fn a_host_resolves_as_a_role_distinct_from_any_board() {
        let inv = parse(BOARD_AND_HOST).unwrap();

        let host = inv.host("gateway").unwrap();
        assert_eq!(host.address, "10.77.0.10:7700");
        assert_eq!(host.deploy, "root@10.77.0.10");
        assert_eq!(
            host.identity,
            PathBuf::from("/var/lib/hil-rig/identity.seed")
        );
        assert_eq!(host.cert, None);
        assert!(host.node_key.is_some());

        assert_eq!(inv.hosts().len(), 1);
        assert_eq!(inv.boards().len(), 1, "a host is not counted as a board");
        assert!(inv.board("gateway").is_err());
        assert!(inv.host("alpha").is_err());

        let missing = inv.host("relay").unwrap_err();
        assert!(missing.known.contains("gateway"), "{missing}");
    }

    /// One role names one device, whichever table it is in.
    #[test]
    fn a_role_named_by_a_board_and_a_host_is_refused() {
        let text = r#"
[[board]]
role = "alpha"
kind = "nrf52840-dongle"
usb  = "CD1F4A0099EE"

[[host]]
role     = "alpha"
address  = "10.77.0.10:7700"
deploy   = "root@10.77.0.10"
identity = "/var/lib/hil-rig/identity.seed"
"#;
        assert!(
            matches!(parse(text), Err(InventoryError::DuplicateRole { role }) if role == "alpha")
        );
    }

    /// Adding the table changed nothing for a file without one.
    #[test]
    fn an_inventory_without_hosts_parses_as_before() {
        let inv = parse(TWO_BOARDS).unwrap();
        assert!(inv.hosts().is_empty());
        assert_eq!(inv.boards().len(), 2);
        assert!(inv.host("alpha").is_err());
    }

    /// A host the rig has no credential for cannot be attached, so the entry
    /// is incomplete rather than a host whose tests would fail on connect.
    #[test]
    fn a_host_without_an_identity_is_refused() {
        let text = r#"
[[host]]
role    = "gateway"
address = "10.77.0.10:7700"
deploy  = "root@10.77.0.10"
"#;
        assert!(matches!(parse(text), Err(InventoryError::Parse { .. })));
    }

    /// An address with no port is caught at load, naming the role, rather than
    /// as a connect error in the middle of a test.
    #[test]
    fn a_host_address_without_a_port_is_refused() {
        let text = BOARD_AND_HOST.replace("10.77.0.10:7700", "10.77.0.10");
        assert!(matches!(
            parse(&text),
            Err(InventoryError::BadAddress { role, .. }) if role == "gateway"
        ));
    }

    /// A pin that is not a 32-byte key would be refused at every attach; say
    /// so once, at load.
    #[test]
    fn a_host_node_key_that_is_not_a_key_is_refused() {
        let text = BOARD_AND_HOST.replace(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "d75a98",
        );
        assert!(matches!(
            parse(&text),
            Err(InventoryError::BadNodeKey { role }) if role == "gateway"
        ));
    }

    /// One role names one device, across both tables: a test that asks for
    /// "lora" must not get a different part depending on which lookup it used.
    #[test]
    fn a_role_shared_by_a_board_and_a_radio_is_refused() {
        let text = r#"
[[board]]
role = "lora"
kind = "nrf52840-dongle"
usb  = "CD1F4A0099EE"

[[radio]]
role         = "lora"
kind         = "rylr998"
usb          = "0001"
frequency_hz = 915000000
"#;
        assert!(
            matches!(parse(text), Err(InventoryError::DuplicateRole { role }) if role == "lora")
        );
    }

    /// The same blank-serial hazard as a board's: an empty `usb` would match any
    /// adapter that reports no serial.
    #[test]
    fn a_radio_with_an_empty_usb_serial_is_refused() {
        let text = r#"
[[radio]]
role         = "lora"
kind         = "rylr998"
usb          = " "
frequency_hz = 915000000
"#;
        assert!(
            matches!(parse(text), Err(InventoryError::EmptyUsbSerial { role }) if role == "lora")
        );
    }

    /// The ordinary case: a role the file names resolves to that board.
    #[test]
    fn a_named_role_resolves_to_its_board() {
        let inv = parse(TWO_BOARDS).unwrap();

        let alpha = inv.board("alpha").unwrap();
        assert_eq!(alpha.kind, BoardKind::Nrf52840Dk);
        assert_eq!(alpha.probe.as_deref(), Some("001050288335"));
        assert_eq!(alpha.usb, "F4CE3684A1B2");

        let dongle = inv.board("dongle").unwrap();
        assert_eq!(dongle.kind, BoardKind::Nrf52840Dongle);
        assert_eq!(dongle.probe, None);
    }

    /// A role the inventory does not name is a *skip*, and the reason names
    /// both the role asked for and what is actually attached — an operator
    /// reading "skipped" needs to know whether to plug something in or fix a
    /// name.
    #[test]
    fn an_unknown_role_is_a_skip_that_names_what_is_attached() {
        let inv = parse(TWO_BOARDS).unwrap();

        let missing = inv.board("beta").unwrap_err();
        assert_eq!(missing.role, "beta");
        assert_eq!(missing.source.as_deref(), Some(Path::new("hil.toml")));

        let msg = missing.to_string();
        assert!(msg.contains("beta"), "{msg}");
        assert!(msg.contains("alpha"), "{msg}");
        assert!(msg.contains("dongle"), "{msg}");
    }

    /// **The rule the whole module exists for.** No inventory file is the
    /// ordinary state of a developer laptop, so it yields an empty inventory
    /// and every test skips — never an error, or `just hil` fails for everyone
    /// who has no boards and gets switched off.
    #[test]
    fn an_absent_inventory_is_empty_rather_than_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let inv = Inventory::discover_from(dir.path()).unwrap();

        assert!(inv.boards().is_empty());

        let missing = inv.board("alpha").unwrap_err();
        assert_eq!(missing.source, None);
        assert!(
            missing.to_string().contains(INVENTORY_PATH_ENV),
            "the no-inventory skip should say how to create one: {missing}"
        );
    }

    /// The counterpart rule: a file that *exists* and is broken is a failure.
    /// Rounding this to a skip would make a typo indistinguishable from an
    /// unplugged board.
    #[test]
    fn a_malformed_inventory_is_an_error_rather_than_a_skip() {
        let err = parse("[[board]\nrole = ").unwrap_err();
        assert!(matches!(err, InventoryError::Parse { .. }), "{err:?}");
    }

    /// An unknown `kind` is a parse error, not a board the harness cannot
    /// flash: the set of parts a rig knows how to drive is closed. (`esp32h2`
    /// is a real Espressif part, with no board here.)
    #[test]
    fn an_unknown_board_kind_is_a_parse_error() {
        let err = parse(
            r#"
[[board]]
role = "alpha"
kind = "esp32h2"
usb  = "ABC"
"#,
        )
        .unwrap_err();
        assert!(matches!(err, InventoryError::Parse { .. }), "{err:?}");
    }

    /// Two entries claiming one role has no single answer, so it is rejected at
    /// load time rather than resolved by file order.
    #[test]
    fn a_duplicate_role_is_rejected() {
        let err = parse(
            r#"
[[board]]
role = "alpha"
kind = "nrf52840-dk"
probe = "AAA"
usb  = "111"

[[board]]
role = "alpha"
kind = "nrf52840-dk"
probe = "BBB"
usb  = "222"
"#,
        )
        .unwrap_err();
        match err {
            InventoryError::DuplicateRole { role } => assert_eq!(role, "alpha"),
            other => panic!("expected DuplicateRole, got {other:?}"),
        }
    }

    /// A DK is flashed and reset through its probe, so an entry without a probe
    /// serial describes a board nothing can drive. Caught here because this
    /// failure names the config line; the same mistake caught at flash time
    /// names a `probe-rs` exit code.
    #[test]
    fn a_probed_board_without_a_probe_serial_is_rejected() {
        let err = parse(
            r#"
[[board]]
role = "alpha"
kind = "nrf52840-dk"
usb  = "111"
"#,
        )
        .unwrap_err();
        match err {
            InventoryError::ProbeRequired { role, kind } => {
                assert_eq!(role, "alpha");
                assert_eq!(kind, BoardKind::Nrf52840Dk);
            }
            other => panic!("expected ProbeRequired, got {other:?}"),
        }
    }

    /// ...and the dongle, which has no probe at all, is not held to that rule.
    #[test]
    fn a_dongle_needs_no_probe_serial() {
        let inv = parse(
            r#"
[[board]]
role = "dongle"
kind = "nrf52840-dongle"
usb  = "111"
"#,
        )
        .unwrap();
        assert!(!inv.board("dongle").unwrap().kind.has_probe());
    }

    /// The WL55 Nucleo is a probed board with its own `probe-rs` chip name.
    #[test]
    fn a_wl55_nucleo_resolves_with_its_chip() {
        let inv = parse(
            r#"
[[board]]
role  = "wl55"
kind  = "stm32wl55-nucleo"
probe = "003900314142500E20353451"
usb   = "003900314142500E20353451"
"#,
        )
        .unwrap();

        let board = inv.board("wl55").unwrap();
        assert_eq!(board.kind, BoardKind::Stm32wl55Nucleo);
        assert!(board.kind.has_probe());
        assert_eq!(board.kind.chip(), "STM32WL55JCIx");
    }

    /// The ESP32-S3 is a probed board: its on-die USB-Serial-JTAG is both the
    /// probe `probe-rs` drives and the management port, one USB device under
    /// one serial (its MAC), as the WL55's STLINK is (wf-360).
    #[test]
    fn an_esp32s3_resolves_with_its_chip() {
        let inv = parse(
            r#"
[[board]]
role  = "esp32s3"
kind  = "esp32s3"
probe = "C4:9E:7E:12:B8:08"
usb   = "C4:9E:7E:12:B8:08"
"#,
        )
        .unwrap();

        let board = inv.board("esp32s3").unwrap();
        assert_eq!(board.kind, BoardKind::Esp32s3);
        assert_eq!(board.kind.name(), "esp32s3");
        assert!(board.kind.has_probe());
        assert_eq!(board.kind.chip(), "esp32s3");
        assert_eq!(board.kind.boot_remap_register(), None);
    }

    /// An ESP32-S3 entry is a probed one, so it must name its probe.
    #[test]
    fn an_esp32s3_without_a_probe_is_refused() {
        let err = parse(
            r#"
[[board]]
role = "esp32s3"
kind = "esp32s3"
usb  = "C4:9E:7E:12:B8:08"
"#,
        )
        .unwrap_err();
        assert!(
            matches!(err, InventoryError::ProbeRequired { .. }),
            "{err:?}"
        );
    }

    /// The ESP32-C6 is the S3's shape on a RISC-V core: the same on-die
    /// USB-Serial-JTAG, so one serial (its MAC) names both the probe and the
    /// management port. Its chip is its own, never the S3's: `probe-rs` picks
    /// a flash algorithm and a core by it.
    #[test]
    fn an_esp32c6_resolves_with_its_chip() {
        let inv = parse(
            r#"
[[board]]
role  = "esp32c6"
kind  = "esp32c6"
probe = "AC:EB:E6:0B:AA:2C"
usb   = "AC:EB:E6:0B:AA:2C"
"#,
        )
        .unwrap();

        let board = inv.board("esp32c6").unwrap();
        assert_eq!(board.kind, BoardKind::Esp32c6);
        assert_eq!(board.kind.name(), "esp32c6");
        assert!(board.kind.has_probe());
        assert_eq!(board.kind.chip(), "esp32c6");
        assert_eq!(board.kind.boot_remap_register(), None);
    }

    /// A C6 entry is a probed one, so it must name its probe, as the S3's must.
    #[test]
    fn an_esp32c6_without_a_probe_is_refused() {
        let err = parse(
            r#"
[[board]]
role = "esp32c6"
kind = "esp32c6"
usb  = "AC:EB:E6:0B:AA:2C"
"#,
        )
        .unwrap_err();
        assert!(
            matches!(err, InventoryError::ProbeRequired { .. }),
            "{err:?}"
        );
    }

    /// The original ESP32 has no USB of its own: a dev board's socket is a
    /// CP2102/CH340 bridge to UART0, which carries the management API, and
    /// there is no on-die JTAG behind it. So it is the dongle's shape, a board
    /// with a management port and no probe, whose `usb` is the bridge's
    /// serial.
    #[test]
    fn an_original_esp32_resolves_without_a_probe() {
        let inv = parse(
            r#"
[[board]]
role = "esp32"
kind = "esp32"
usb  = "02A5F1E3"
"#,
        )
        .unwrap();

        let board = inv.board("esp32").unwrap();
        assert_eq!(board.kind, BoardKind::Esp32);
        assert_eq!(board.kind.name(), "esp32");
        assert!(!board.kind.has_probe());
        assert!(board.kind.has_management_port());
        assert_eq!(board.kind.chip(), "esp32");
        assert_eq!(board.kind.boot_remap_register(), None);
    }

    /// The WL55 relay links no management port (design 25 §9, #75), so the
    /// harness must not try to attach one; every nRF kind serves it, and so
    /// does every ESP: over USB-Serial-JTAG on the S3 and C6, over UART0 on
    /// the original ESP32.
    #[test]
    fn only_the_wl55_relay_has_no_management_port() {
        assert!(BoardKind::Nrf52840Dk.has_management_port());
        assert!(BoardKind::Nrf52840Dongle.has_management_port());
        assert!(!BoardKind::Stm32wl55Nucleo.has_management_port());
        assert!(BoardKind::Esp32s3.has_management_port());
        assert!(BoardKind::Esp32c6.has_management_port());
        assert!(BoardKind::Esp32.has_management_port());
    }

    /// **This board's probe and management port are the same USB device**, so
    /// its `probe` and `usb` serials are equal — the STLINK-V3E presents the
    /// debug interface and the VCP from one device.
    ///
    /// Pinned because the nRF DK's `hil.toml` comment says the opposite for
    /// *its* hardware ("the J-Link's two CDC-ACM interfaces share one serial
    /// between them and are not the mgmt port"), which is easy to read as a
    /// rule. Adding a uniqueness check between the two fields would reject a
    /// correct WL55 inventory.
    #[test]
    fn a_probe_and_management_port_may_share_one_serial() {
        let serial = "003900314142500E20353451";
        let inv = parse(&format!(
            r#"
[[board]]
role  = "wl55"
kind  = "stm32wl55-nucleo"
probe = "{serial}"
usb   = "{serial}"
"#
        ))
        .unwrap();

        let board = inv.board("wl55").unwrap();
        assert_eq!(board.probe.as_deref(), Some(serial));
        assert_eq!(board.usb, serial);
    }

    /// ...and it is still held to the probe rule: a probed board with no probe
    /// serial is something nothing can flash or reset.
    #[test]
    fn a_wl55_nucleo_without_a_probe_serial_is_rejected() {
        let err = parse(
            r#"
[[board]]
role = "wl55"
kind = "stm32wl55-nucleo"
usb  = "111"
"#,
        )
        .unwrap_err();
        match err {
            InventoryError::ProbeRequired { role, kind } => {
                assert_eq!(role, "wl55");
                assert_eq!(kind, BoardKind::Stm32wl55Nucleo);
            }
            other => panic!("expected ProbeRequired, got {other:?}"),
        }
    }

    /// **The inventory is found by searching upward, not by trusting the
    /// working directory.**
    ///
    /// Cargo runs a test with its working directory set to the *package* root
    /// (`libs/wayfinder-hil`), not the workspace root where `hil.toml` lives —
    /// so a bare relative path finds nothing, and the failure is the worst
    /// shape available: every test skips as if no boards were attached, on a
    /// bench where they are. Searching upward is how cargo finds `Cargo.toml`
    /// and git finds `.git`, and it makes the file work from the workspace
    /// root, from a crate directory, and under nextest alike.
    #[test]
    fn the_inventory_is_found_in_an_ancestor_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("hil.toml"), TWO_BOARDS).unwrap();

        let deep = root.join("libs/wayfinder-hil/src");
        std::fs::create_dir_all(&deep).unwrap();

        let found = Inventory::discover_from(&deep).unwrap();
        assert_eq!(found.boards().len(), 2, "searching up from {deep:?}");
        assert!(found.board("alpha").is_ok());

        // ...and from the directory holding it.
        assert_eq!(Inventory::discover_from(root).unwrap().boards().len(), 2);
    }

    /// No ancestor has one: an empty inventory, which is the ordinary state of
    /// a machine with no boards — not an error, and not a search that walks off
    /// the filesystem.
    #[test]
    fn no_inventory_in_any_ancestor_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();

        let found = Inventory::discover_from(&deep).unwrap();
        assert!(found.boards().is_empty());
        assert_eq!(found.board("alpha").unwrap_err().source, None);
    }

    /// A file naming no boards is valid and empty — the state of a rig whose
    /// boards are all unplugged, which must skip rather than fail.
    #[test]
    fn an_empty_inventory_file_names_no_boards() {
        let inv = parse("").unwrap();
        assert!(inv.boards().is_empty());
        let msg = inv.board("alpha").unwrap_err().to_string();
        assert!(msg.contains("no boards at all"), "{msg}");
    }

    /// The nRF52840 kinds, which the management-attach fault test (#106) runs
    /// against: a DK and a dongle run the same USB stack.
    const NRF52840: &[BoardKind] = &[BoardKind::Nrf52840Dk, BoardKind::Nrf52840Dongle];

    /// Every board of the asked-for kinds comes back, in file order, so a test
    /// that can run on any nRF52840 runs on the rack's dongle as well as on a
    /// bench DK, instead of skipping because no board is called `alpha`.
    #[test]
    fn boards_of_kind_returns_every_match_in_file_order() {
        let inv = parse(&format!("{TWO_BOARDS}{WL55_AND_RADIO}")).unwrap();

        let roles: Vec<&str> = inv
            .boards_of_kind(NRF52840)
            .unwrap()
            .iter()
            .map(|b| b.role.as_str())
            .collect();
        assert_eq!(roles, ["alpha", "dongle"]);

        let wl55: Vec<&str> = inv
            .boards_of_kind(&[BoardKind::Stm32wl55Nucleo])
            .unwrap()
            .iter()
            .map(|b| b.role.as_str())
            .collect();
        assert_eq!(wl55, ["wl55"]);
    }

    /// No board of the kinds is a skip reason that names the kinds asked for,
    /// the file consulted, and what it does name, as `Missing` does for a
    /// role: the operator has to know whether to plug something in.
    #[test]
    fn no_board_of_the_kinds_names_the_kinds_and_what_is_attached() {
        let inv = parse(WL55_AND_RADIO).unwrap();

        let missing = inv.boards_of_kind(NRF52840).unwrap_err();
        let line = missing.to_string();
        assert!(line.contains("nrf52840-dk"), "{line}");
        assert!(line.contains("nrf52840-dongle"), "{line}");
        assert!(line.contains("hil.toml"), "{line}");
        assert!(line.contains("wl55 (stm32wl55-nucleo)"), "{line}");
    }

    /// With no inventory at all the reason says so, rather than claiming a
    /// file named nothing.
    #[test]
    fn no_inventory_is_its_own_reason_for_a_kind() {
        let line = Inventory::empty()
            .boards_of_kind(NRF52840)
            .unwrap_err()
            .to_string();
        assert!(line.contains("no HIL inventory"), "{line}");
        assert!(line.contains("nrf52840-dk"), "{line}");
    }

    /// A kind's name is the string `hil.toml` spells it with, so a skip line
    /// can be pasted back into the file.
    #[test]
    fn a_kind_name_parses_back_to_that_kind() {
        for kind in [
            BoardKind::Nrf52840Dk,
            BoardKind::Nrf52840Dongle,
            BoardKind::Stm32wl55Nucleo,
        ] {
            let text = format!(
                "[[board]]\nrole = \"x\"\nkind = \"{}\"\nprobe = \"p\"\nusb = \"u\"\n",
                kind.name()
            );
            let inv = parse(&text).unwrap_or_else(|e| panic!("{}: {e}", kind.name()));
            assert_eq!(inv.boards()[0].kind, kind);
        }
    }

    /// A DK on a switched hub port (design 43 §4.5), and a dongle on none.
    const POWERED: &str = r#"
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "001050288335"
usb   = "F4CE3684A1B2"
power = { hub = "1-1.4", port = 2 }

[[board]]
role = "dongle"
kind = "nrf52840-dongle"
usb  = "CD1F4A0099EE"
"#;

    /// A `power` table parses into the uhubctl location and port it names,
    /// and a board without one parses as before.
    #[test]
    fn a_power_table_parses() {
        let inv = parse(POWERED).unwrap();
        let alpha = inv.board("alpha").unwrap();
        assert_eq!(
            alpha.power,
            Some(PowerSpec {
                hub: "1-1.4".to_string(),
                port: 2,
            })
        );
        assert_eq!(inv.board("dongle").unwrap().power, None);
    }

    /// Half a `power` table is a broken inventory, never a board without
    /// power: an operator who wrote the hub meant the board to be switchable,
    /// and rounding the omission to "not switchable" would turn every power
    /// test on it into a silent skip.
    #[test]
    fn a_power_table_without_a_port_is_an_error() {
        let text = POWERED.replace(
            "power = { hub = \"1-1.4\", port = 2 }",
            "power = { hub = \"1-1.4\" }",
        );
        let err = parse(&text).expect_err("a power table needs its port");
        assert!(matches!(err, InventoryError::Parse { .. }), "{err:?}");
    }

    /// uhubctl numbers ports from 1, so port 0 switches nothing.
    #[test]
    fn a_power_port_of_zero_is_an_error() {
        let text = POWERED.replace("port = 2", "port = 0");
        let err = parse(&text).expect_err("port 0 is not a hub port");
        assert!(
            matches!(&err, InventoryError::BadPower { role, .. } if role == "alpha"),
            "{err:?}"
        );
    }

    /// The hub is a uhubctl location (`1-1.4`), copied from `uhubctl`'s own
    /// listing. Anything else is refused at load time, so the typo names the
    /// config line rather than surfacing as "no compatible hubs" mid-run --
    /// and an empty one, which uhubctl would read as "every hub", never gets
    /// as far as a command line.
    #[test]
    fn a_hub_that_is_not_a_uhubctl_location_is_an_error() {
        for hub in [
            "", " ", "hub1", "1-1/4", "-a", "1-", "1-1.", "1--1", "1-1.4 ",
        ] {
            let text = POWERED.replace("\"1-1.4\"", &format!("{hub:?}"));
            let err = parse(&text).expect_err(hub);
            assert!(
                matches!(&err, InventoryError::BadPower { role, .. } if role == "alpha"),
                "{hub:?}: {err:?}"
            );
        }
        for hub in ["1", "1-1", "1-1.4", "2-1.4.3", "10-2"] {
            let text = POWERED.replace("\"1-1.4\"", &format!("{hub:?}"));
            assert!(parse(&text).is_ok(), "{hub:?} is a uhubctl location");
        }
    }

    /// Two boards on one switched port would both lose power when a test
    /// cycled either, which is a second board's state changing under a test
    /// that never asked for it.
    #[test]
    fn two_boards_on_one_switched_port_are_an_error() {
        let text = POWERED.replace(
            "usb  = \"CD1F4A0099EE\"",
            "usb  = \"CD1F4A0099EE\"\npower = { hub = \"1-1.4\", port = 2 }",
        );
        let err = parse(&text).expect_err("one port, two boards");
        assert!(
            matches!(&err, InventoryError::SharedPowerPort { role, other, .. }
                if role == "dongle" && other == "alpha"),
            "{err:?}"
        );

        let text = POWERED.replace(
            "usb  = \"CD1F4A0099EE\"",
            "usb  = \"CD1F4A0099EE\"\npower = { hub = \"1-1.4\", port = 3 }",
        );
        assert!(parse(&text).is_ok(), "another port on the same hub is fine");
    }

    /// Asking for a switchable board that has no `power` entry is a skip whose
    /// reason names `power` -- distinct from a role the file does not name at
    /// all, because the operator's fix is different (wire it to a hub, not
    /// plug it in).
    #[test]
    fn a_board_without_power_is_a_skip_that_names_power() {
        let inv = parse(POWERED).unwrap();

        let (spec, power) = inv.powered_board("alpha").unwrap();
        assert_eq!(spec.role, "alpha");
        assert_eq!(power.port, 2);

        let missing = inv.powered_board("dongle").unwrap_err();
        assert_eq!(missing.role, "dongle");
        assert_eq!(missing.lacks, Some(Capability::Power));
        let msg = missing.to_string();
        assert!(msg.contains("`power`"), "{msg}");
        assert!(!msg.contains("names no board"), "the board exists: {msg}");

        let missing = inv.powered_board("beta").unwrap_err();
        assert_eq!(missing.lacks, None, "an absent role is the ordinary skip");
    }

    /// `BoardKind::ALL` names every variant once. The match has no wildcard,
    /// so a new kind does not compile until it is placed here, and then the
    /// assertion fails until it is in `ALL`.
    #[test]
    fn every_kind_is_in_all() {
        let position = |kind: BoardKind| match kind {
            BoardKind::Nrf52840Dk => 0,
            BoardKind::Nrf52840Dongle => 1,
            BoardKind::Stm32wl55Nucleo => 2,
            BoardKind::Esp32s3 => 3,
            BoardKind::Esp32c6 => 4,
            BoardKind::Esp32 => 5,
        };
        let mut seen = [false; BoardKind::ALL.len()];
        for kind in BoardKind::ALL {
            assert!(!seen[position(kind)], "{kind:?} is in ALL twice");
            seen[position(kind)] = true;
        }
        assert!(seen.iter().all(|&s| s), "ALL misses a kind: {seen:?}");
    }
}
