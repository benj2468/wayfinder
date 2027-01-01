extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::SocketAddr;
use serde::Deserialize;
use serde::Serialize;

/// Per-link adaptive OGM emission bounds (Trickle backoff, RFC 6206), supplied
/// at runtime by each link's configuration so a fast LAN link and a slow LoRa
/// link can back off on different schedules.  The emission interval starts at
/// `i_min_ms`, doubles toward `i_max_ms` while the topology is stable, and snaps
/// back to `i_min_ms` whenever the routing view changes.
#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub struct TrickleConfig {
    /// Smallest (most aggressive) OGM interval, in milliseconds — the interval
    /// the link resets to on any topology change and the floor of the backoff.
    #[serde(default = "TrickleConfig::default_i_min_ms")]
    pub i_min_ms: u64,
    /// Largest (quietest) OGM interval, in milliseconds — the ceiling the
    /// doubling backoff saturates at while the topology stays stable.
    #[serde(default = "TrickleConfig::default_i_max_ms")]
    pub i_max_ms: u64,
}

impl TrickleConfig {
    /// Default `i_min`: 1 s — quick enough to reconverge promptly after a change.
    const fn default_i_min_ms() -> u64 {
        1_000
    }
    /// Default `i_max`: 32 s — quiet in steady state versus the former fixed 10 s.
    const fn default_i_max_ms() -> u64 {
        32_000
    }
    /// The configured minimum interval as a [`core::time::Duration`].
    pub fn i_min(&self) -> core::time::Duration {
        core::time::Duration::from_millis(self.i_min_ms)
    }
    /// The configured maximum interval as a [`core::time::Duration`].
    pub fn i_max(&self) -> core::time::Duration {
        core::time::Duration::from_millis(self.i_max_ms)
    }
}

impl Default for TrickleConfig {
    fn default() -> Self {
        Self {
            i_min_ms: Self::default_i_min_ms(),
            i_max_ms: Self::default_i_max_ms(),
        }
    }
}

/// Which on-air advertising format(s) a [`Ble`](LinkTransport::Ble) link
/// transmits.
///
/// Legacy (non-extended) advertising caps advertising data at 31 bytes, which
/// after this link's own framing leaves 18 bytes of frame content per
/// fragment; Bluetooth 5's extended advertising raises that to 231 — roughly
/// thirteenfold — collapsing a full-cert OGM from 14 fragments to 2. Since a frame costs
/// `advertise_dwell_ms × fragment_count` and arrives only if *every* fragment
/// does, that is a large latency *and* reliability difference.
///
/// The catch is that extended advertising needs a Bluetooth 5-capable
/// controller on **both** ends, and this medium has no round trip to negotiate
/// over — so which format(s) to send is a local operator decision, and the
/// node logs its own controller's reported capability at startup as the
/// evidence for making it. Every node receives both formats regardless of this
/// setting, which is what lets a mesh be upgraded node by node rather than in
/// one coordinated cutover.
///
/// A serde-facing mirror of `blue::BleSendMode`: this crate cannot name that
/// type, since `blue` depends on `wayfinder` and not the reverse — the same
/// reason `default_ble_advertise_dwell_ms` restates a constant rather than
/// referencing it. `bins/wayfinder-tap` converts between the two.
///
/// The reverse factoring — `blue` naming *this* type, so only one exists — is
/// blocked for a separate reason worth recording, since the dependency
/// direction alone would permit it: this module sits behind the `alloc`
/// feature (`alloc = ["dep:serde"]`), and `blue` pins `wayfinder` with
/// `default-features = false` to keep serde out of the SoftDevice image.
/// `BleSendMode` is read on the firmware side (`blue::NrfBleLink::new`), so
/// naming it from here would pull alloc+serde into a `thumbv7em` build.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BleSendMode {
    /// Transmit legacy-format advertisements only. Heard by every peer,
    /// upgraded or not. The default: the only setting that depends on nothing
    /// about any peer's hardware.
    #[default]
    Legacy,
    /// Transmit extended-format only — the least airtime, but a peer whose
    /// controller cannot receive extended PDUs never hears this node at all.
    /// Choose it only once every peer in radio range is confirmed capable.
    Extended,
    /// Transmit both, each independently fragmented at its own budget. Costs
    /// roughly the sum of the two formats' airtime, paid deliberately during a
    /// rollout so every peer keeps working whichever formats it can receive.
    Both,
}

/// A single mesh interface's transport carrier (how its frames cross the wire).
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum LinkTransport {
    /// Carry the link over UDP, bridging a local bind address to a fixed remote.
    Udp {
        /// Local address the UDP socket binds to.
        bind_addr: SocketAddr,
        /// Remote peer the socket is connected to (send/recv target).
        remote_addr: SocketAddr,
    },
    /// Carry the link over an unconnected UDP socket that reaches every peer
    /// on a shared IP network without a static remote address: the UDP analog
    /// of [`RawL2`](LinkTransport::RawL2), for when `CAP_NET_RAW` isn't
    /// available or the peers aren't on the same L2 broadcast domain. Needs no
    /// special privilege, unlike `RawL2`/`RawIp`.
    UdpMulti {
        /// Local address the socket binds to.
        bind_addr: SocketAddr,
        /// Where a [`Mac::BROADCAST`](interfaces::frame::Mac::BROADCAST)/
        /// multicast-destined frame is sent, in one of three shapes:
        ///
        /// - an **IPv4 broadcast** address (subnet or limited) — the socket
        ///   enables `SO_BROADCAST` and sends there directly; no
        ///   `multicast_interface`, since there is no group to join;
        /// - an **IPv4 or IPv6 multicast group** — the socket joins it on
        ///   `multicast_interface` (**required** for both families) and pins
        ///   its outgoing multicast to that same NIC;
        /// - `None` — the hub/star mode described below.
        ///
        /// Every other destination is reached once its transport address has
        /// been learned from a received frame — in practice, the periodic OGM
        /// every mesh node broadcasts — so there is nothing else to configure
        /// per peer.
        ///
        /// `None` is the hub/star-topology mode: there is no real broadcast
        /// domain to send one datagram into (a Tailscale tunnel is exactly
        /// this — point-to-point WireGuard links, not a shared segment), so a
        /// broadcast/multicast-destined frame is instead fanned out to every
        /// peer this node has learned. Same zero-per-peer-config precedent as
        /// [`RawL2`](LinkTransport::RawL2), which has no discovery address at
        /// all. Left unconfigured (rather than defaulting to it), so an
        /// operator has to choose the mode rather than a link silently
        /// changing behavior when a field is omitted.
        #[serde(default)]
        discovery_addr: Option<SocketAddr>,
        /// NIC to join the multicast group on, and to send this link's
        /// multicast out of. **Required whenever `discovery_addr` is a
        /// multicast group, IPv4 or IPv6 alike**: multicast is scoped to one
        /// interface on both families — the membership is joined on a NIC and
        /// datagrams leave by a NIC — and leaving either to the routing table
        /// is how a link ends up listening on one NIC and transmitting out
        /// another. Meaningless (and rejected by validation) when
        /// `discovery_addr` is `None` or an IPv4 *broadcast* address, since
        /// there is then no group to join.
        #[serde(default)]
        multicast_interface: Option<String>,
    },
    /// Carry the link over a raw IP socket (`AF_INET`/`SOCK_RAW`), point-to-point
    /// like [`Udp`](LinkTransport::Udp) but using an IP protocol number instead
    /// of UDP ports.  Requires `CAP_NET_RAW`.
    RawIp {
        /// Local IP address the raw socket binds to.
        bind_addr: IpAddr,
        /// Remote peer the socket is connected to (send/recv target).
        remote_addr: IpAddr,
        /// IP protocol number carried in the IPv4 header's protocol field
        /// (e.g. a value from the experimental/unassigned range).
        protocol: u8,
    },
    /// Carry the link natively over a raw L2 packet socket (`AF_PACKET`) bound to
    /// a NIC.  Our frames map directly onto Ethernet frames; multi-access, routed
    /// by destination MAC.  Requires `CAP_NET_RAW`.
    ///
    /// An Ethernet card is told to accept this node's mesh address beside its
    /// own.  A Wi-Fi card cannot be, so give it the mesh address first (`ip link
    /// set dev <interface> address <mesh address>`), or it drops the data sent
    /// to this node.
    RawL2 {
        /// Name of the network interface to bind to (e.g. `"eth0"`).
        interface: String,
        /// EtherType this interface filters received frames on and stamps onto
        /// sent frames.
        ethertype: u16,
    },
    /// Carry the link over a REYAX RYLR998/RYLR498 LoRa module attached to a
    /// local serial port (see `libs/rylr998`). LoRa is a shared broadcast
    /// medium; the mesh filters on the embedded `Mac`, not on `address`.
    Rylr998 {
        /// Serial device path the module is attached to (e.g. `/dev/ttyUSB0`).
        device: String,
        /// UART baud rate. Defaults to the module's factory rate (115200).
        #[serde(default = "LinkTransport::default_rylr998_baud_rate")]
        baud_rate: u32,
        /// This node's `AT+ADDRESS` value. Must be distinct from every other
        /// node sharing `network_id` — the fragment reassembler keys on it
        /// (see `libs/rylr998/CLAUDE.md`'s fragmentation deployment note).
        address: u16,
        /// `AT+NETWORKID` group; only modules sharing this ID exchange packets.
        network_id: u8,
        /// LoRa spreading factor (`AT+PARAMETER`'s first field): 5..=11.
        spreading_factor: u8,
        /// RF channel bandwidth in kHz (`AT+PARAMETER`'s second field): 125,
        /// 250, or 500.
        bandwidth_khz: u16,
        /// LoRa coding rate, as the `4/x` denominator (`AT+PARAMETER`'s third
        /// field): 5, 6, 7, or 8.
        coding_rate_denominator: u8,
        /// Programming preamble length (`AT+PARAMETER`'s fourth field).
        preamble: u8,
    },
    /// Carry the link over BLE connectionless advertising, via a Linux host's
    /// BlueZ stack (see `libs/blue`). Like LoRa, a shared broadcast medium
    /// the mesh filters by the embedded `Mac`; unlike it, no addressing needs
    /// configuring, since BLE advertiser addresses are already globally
    /// distinct per controller.
    ///
    /// Interoperates on-air with the bare-metal BLE link an nRF52840 node
    /// runs, so a `wayfinder-tap` host can front a terminal mesh of MCUs.
    Ble {
        /// BlueZ adapter to use (e.g. `hci0`). Omit to use the system's
        /// default adapter — the right choice on a host with one controller.
        #[serde(default)]
        adapter: Option<String>,
        /// How long each fragment's advertisement is held registered with
        /// BlueZ, in milliseconds. This is the link's airtime/latency knob:
        /// too short and a fragment can be retired before the controller ever
        /// puts it on the air, too long and every frame pays
        /// `advertise_dwell_ms × fragment_count` (up to 14 fragments). See
        /// `blue::BleLinkParams::advertise_dwell` for the full trade-off.
        #[serde(default = "LinkTransport::default_ble_advertise_dwell_ms")]
        advertise_dwell_ms: u64,
        /// Which on-air advertising format(s) this link transmits.
        ///
        /// Receiving is unaffected — a node always reassembles both — so this
        /// chooses only what the node costs the air and which peers can hear
        /// it. Defaults to [`BleSendMode::Legacy`], the only setting with no
        /// dependency on a peer's hardware.
        #[serde(default)]
        send_mode: BleSendMode,
    },
    /// Test Link, used for testing only, will fail validation in real mode
    Test {
        /// Name of the in-process test `Switch` this link attaches to.
        switch_name: String,
    },
}

impl LinkTransport {
    /// The RYLR998/RYLR498's factory-default UART baud rate.
    fn default_rylr998_baud_rate() -> u32 {
        115_200
    }

    /// A short, stable label for this transport kind (`"udp"`, `"lora"`, …),
    /// used to synthesize an interface name for a link whose config gave none
    /// (see [`LinkConfig::interface_name`]).  Kept distinct per variant so two
    /// unnamed links of different kinds never collide on a label.
    pub fn kind(&self) -> &'static str {
        match self {
            LinkTransport::Udp { .. } => "udp",
            LinkTransport::UdpMulti { .. } => "udpm",
            LinkTransport::RawIp { .. } => "rawip",
            LinkTransport::RawL2 { .. } => "rawl2",
            LinkTransport::Rylr998 { .. } => "lora",
            LinkTransport::Ble { .. } => "ble",
            LinkTransport::Test { .. } => "test",
        }
    }

    /// Default per-fragment advertising dwell: 150 ms, comfortably past
    /// BlueZ's own ~100 ms default advertising interval so each fragment gets
    /// at least one advertising event out. Kept in step with
    /// `blue::BleLinkParams::DEFAULT_ADVERTISE_DWELL`, which this crate can't
    /// reference directly — `blue` depends on `wayfinder`, not the reverse.
    pub fn default_ble_advertise_dwell_ms() -> u64 {
        150
    }
}

// The per-link participation flags live in the allocation-free core so the
// router can gate traffic on them on every deployment; this crate's config
// layer re-exports the type so `wayfinder::config::LinkFeatures` keeps resolving.
pub use crate::features::KeepAliveConfig;
pub use crate::features::LinkFeatures;
pub use crate::link::LinkSpeed;

/// A single mesh interface: its transport carrier, its per-link OGM backoff
/// bounds, and its per-link participation [`features`](LinkConfig::features).
/// The `ogm` block is optional in the config and defaults to
/// [`TrickleConfig::default`] when omitted; the `features` block is optional and
/// defaults to full participation ([`LinkFeatures::default`]).
#[derive(Serialize, Deserialize, Debug)]
pub struct LinkConfig {
    /// Human-readable name for this interface, shown wherever the management
    /// API surfaces per-interface state (the TUI's link tables, the web
    /// dashboard, `wayfinderctl`).  Purely a label — nothing routes on it.
    /// Omit it (or leave it blank) to get the transport-derived fallback
    /// described on [`interface_name`](LinkConfig::interface_name).  Longer than
    /// [`MAX_INTERFACE_NAME_LEN`](crate::MAX_INTERFACE_NAME_LEN) bytes is
    /// truncated by the router that stores it.
    #[serde(default)]
    pub name: Option<String>,
    /// How this link's frames cross the wire.
    #[serde(flatten)]
    pub transport: LinkTransport,
    /// This link's adaptive OGM emission bounds.  The Trickle timer is armed
    /// from these on every link regardless of
    /// [`features.tx_ogm`](LinkFeatures::tx_ogm); when `tx_ogm` is `false` the
    /// timer still runs but the emission is suppressed at poll time, so these
    /// bounds then have no observable effect.
    #[serde(default)]
    pub ogm: TrickleConfig,
    /// This link's participation capabilities.  Defaults to full participation
    /// when omitted.
    #[serde(default)]
    pub features: LinkFeatures,
    /// Overrides how fast this link is taken to be (`slow`, `medium` or
    /// `fast`) when a neighbour is reachable over more than one. Omit it to use
    /// what the transport declares; set it when the transport cannot know, such
    /// as UDP over a satellite modem or raw L2 on a slow radio.
    #[serde(default)]
    pub speed: Option<LinkSpeed>,
}

impl LinkConfig {
    /// This link's display name: the configured [`name`](LinkConfig::name) when
    /// one was given, else a fallback of the transport's
    /// [`kind`](LinkTransport::kind) with the link's registration index
    /// appended (`udp0`, `lora1`).
    ///
    /// The fallback exists so every interface has a label an operator can read,
    /// while still distinguishing two links of the same kind — a node bridging
    /// two UDP segments shows `udp0` and `udp1`, not one ambiguous `udp`.
    /// `idx` is the link's position in the node's link list, the same
    /// `iface_idx` the management API reports it under.
    pub fn interface_name(&self, idx: usize) -> String {
        match self.name.as_deref() {
            Some(n) if !n.is_empty() => n.into(),
            _ => format!("{}{idx}", self.transport.kind()),
        }
    }

    /// Build a test link onto the named switch with default OGM bounds and full
    /// participation.  Keeps the test harness's link construction terse.
    pub fn test(switch_name: impl Into<String>) -> Self {
        Self {
            name: None,
            transport: LinkTransport::Test {
                switch_name: switch_name.into(),
            },
            ogm: TrickleConfig::default(),
            features: LinkFeatures::default(),
            speed: None,
        }
    }
}

/// Transport over which the management API is exposed.
///
/// Only the authenticated, encrypted TLS transport is offered: the management
/// API carries privileged operations (revocation, runtime reconfiguration,
/// enrollment), so it is never exposed in the clear.
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum ServerConfig {
    /// Authenticated, encrypted management API over TLS (the secure transport).
    ///
    /// Clients authenticate by their mesh membership identity carried as an
    /// RFC 7250 raw public key in the TLS handshake; only a non-revoked admin (or,
    /// on an un-enrolled node, a client proving the node's own key) is admitted.
    Tls {
        /// Address the TLS listener binds to.
        addr: SocketAddr,
        /// Path to the node's persistent 32-byte identity seed used as the TLS
        /// server identity (and, before enrollment, the bootstrap key).  When
        /// unset, the node reuses its `[auth]` seed if configured, otherwise it
        /// generates and persists one at
        /// [`default_identity_seed_path`](ServerConfig::default_identity_seed_path).
        #[serde(default)]
        identity_seed_path: Option<String>,
    },
}

impl ServerConfig {
    /// Where a generated management-TLS identity seed is persisted when no path
    /// is configured and no `[auth]` seed is available: alongside the other
    /// runtime-generated identity state under `/var/lib` (cf.
    /// [`TapConfig::default_mac_state_path`]).
    pub fn default_identity_seed_path() -> String {
        String::from("/var/lib/wayfinder/identity.seed")
    }
}

/// Configuration for the local host-facing TAP device.
#[derive(Serialize, Deserialize, Debug)]
pub struct TapConfig {
    /// Name of the kernel TAP device to create.
    pub device_name: String,
    /// Optional IPv4 address to assign to the device.
    ///
    /// When omitted, the TAP is brought up without an IPv4 address — the host
    /// is left to assign one itself (e.g. via DHCP or a separate `ip addr`
    /// call), or to operate the interface at L2 only. The mesh itself routes on
    /// MAC addresses and does not require the TAP to be addressed.
    #[serde(default)]
    pub ip_address: Option<Ipv4Addr>,
    /// Optional IPv4 netmask paired with [`ip_address`](Self::ip_address).
    ///
    /// Only meaningful when an `ip_address` is set. Defaults to `255.255.255.0`
    /// (a /24) when an address is given without an explicit netmask, and is
    /// ignored when no address is set.
    #[serde(default)]
    pub netmask: Option<Ipv4Addr>,
    /// Optional TAP MTU (the largest L3 payload the host stack may hand us in
    /// one frame).
    ///
    /// When omitted, [`TapConfig::DEFAULT_MTU`] is used: it is deliberately
    /// below 1500 so that a host frame at the MTU, once wrapped in mesh
    /// encapsulation ([`TAP_ENCAP_OVERHEAD`] bytes), still fits inside a
    /// 1500-byte carrier without IP fragmentation or a silent oversize drop.
    /// Raise it only when the mesh links run over a lower-overhead carrier
    /// (e.g. `RawL2`) or a jumbo-frame underlay.
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Path persisting this node's TAP MAC address across restarts, for a node
    /// that has **no identity key at all** to derive one from.
    ///
    /// Narrower than it used to be. A node routes under the address its
    /// identity key derives whenever it has one (design 09 §5 — see
    /// [`Keypair::derived_mac`](wayfinder_auth::Keypair::derived_mac)), and
    /// that now includes a node with only a management server configured, since
    /// its TLS server identity is an identity key like any other. So this file
    /// is read only when there is no `[auth]` block, no runtime-installed
    /// identity, *and* no management server — a node that cannot be enrolled
    /// over the wire in any case.
    ///
    /// On first boot a fresh MAC is generated and written here; on every
    /// subsequent boot it is read back and reused, so such a node's mesh
    /// identity does not silently change on restart. A node that *does* have an
    /// identity key logs a warning if this file disagrees with its derived
    /// address, which is the one-time renumber that rule caused.
    ///
    /// Defaults to [`TapConfig::default_mac_state_path`] when unset — the
    /// operator normally never needs to set this.
    #[serde(default)]
    pub mac_state_path: Option<String>,
}

impl TapConfig {
    /// Default IPv4 netmask applied when an [`ip_address`](Self::ip_address) is
    /// configured without an explicit [`netmask`](Self::netmask): a /24.
    pub const DEFAULT_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

    /// Default TAP MTU when [`mtu`](Self::mtu) is unset: `1500` minus the mesh
    /// encapsulation and a conservative underlay allowance ([`TAP_ENCAP_OVERHEAD`]),
    /// so a full-size host frame traverses the mesh without fragmentation.
    pub const DEFAULT_MTU: u16 = 1500 - TAP_ENCAP_OVERHEAD as u16;

    /// Where [`mac_state_path`](Self::mac_state_path) resolves to when unset:
    /// `/var/lib/wayfinder/<device_name>.mac`, following the FHS convention of
    /// keeping runtime-generated state under `/var/lib` (as opposed to the
    /// operator-authored files under `/etc` that [`AuthConfig`] points to).
    pub fn default_mac_state_path(&self) -> String {
        format!("/var/lib/wayfinder/{}.mac", self.device_name)
    }

    /// The effective path to persist/read this node's TAP MAC at: the
    /// configured [`mac_state_path`](Self::mac_state_path), or
    /// [`TapConfig::default_mac_state_path`] when unset.
    pub fn resolved_mac_state_path(&self) -> String {
        self.mac_state_path
            .clone()
            .unwrap_or_else(|| self.default_mac_state_path())
    }
}

/// Hop-by-hop encryption settings: [`Config::encryption`].
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EncryptionConfig {
    /// Whether plain user data is still accepted.
    #[serde(default)]
    pub mode: EncryptionMode,
}

/// Which plain user data an encrypting node accepts.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionMode {
    /// None.
    #[default]
    Strict,
    /// Plain data from a neighbour that has never sent a sealed frame, while
    /// upgrading a mesh.
    Check,
}

impl From<EncryptionMode> for crate::linksec::Mode {
    fn from(mode: EncryptionMode) -> Self {
        match mode {
            EncryptionMode::Strict => Self::Strict,
            EncryptionMode::Check => Self::Check,
        }
    }
}

/// Bytes of encapsulation added to a host L3 payload before it leaves this node
/// over a mesh link, used only to derive [`TapConfig::DEFAULT_MTU`].
///
/// Accounts for, on top of the host L3 payload:
/// - the host Ethernet header carried verbatim with the frame (`14`),
/// - the Wayfinder [`LinkFrame`] header — dst + src + protocol (`14`),
/// - the BATMAN unicast header ([`BatmanUnicastPacket`], `9`),
/// - the pairwise auth trailer present when auth is enabled ([`DIRECTED_TRAILER_LEN`], `24`), and
/// - a conservative allowance for a UDP/IPv4 underlay on a 1500-byte path (`28`).
///
/// The literal is asserted against the real header sizes in the unit tests, so
/// it cannot silently drift if a wire format changes.
///
/// [`LinkFrame`]: crate::interfaces::frame::LinkFrame
/// [`BatmanUnicastPacket`]: batman::wire::BatmanUnicastPacket
/// [`DIRECTED_TRAILER_LEN`]: crate::auth::DIRECTED_TRAILER_LEN
pub const TAP_ENCAP_OVERHEAD: usize = 14 + 14 + 9 + 24 + 28;

/// Configuration for the local host facing Distribution Mechanism
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum LocalDistributionMechanism {
    /// Bridge the mesh onto a host TAP device (see [`TapConfig`]).
    Tap(TapConfig),
    /// Bridge the mesh onto a physical ethernet NIC at L2 (see
    /// [`RawL2EgressConfig`]).
    RawL2Egress(RawL2EgressConfig),
}

/// Configuration for a physical ethernet NIC used as the local host-facing
/// egress, in place of a kernel TAP device.
///
/// Anyone with physical access to this interface gets full L2 mesh access —
/// there is no mesh-identity gate on this path, unlike OGM/management-API
/// auth — so this is meant for a NIC an operator can plug directly into (a
/// field radio's spare ethernet port), not one bridged onto a larger network.
#[derive(Serialize, Deserialize, Debug)]
pub struct RawL2EgressConfig {
    /// Name of the physical NIC to bind (e.g. `"eth1"`).
    ///
    /// Wayfinder does not create or address this device the way it does a
    /// TAP: it must already exist and be up, and any IP addressing (e.g. for
    /// DHCP/management-API reachability) is the host's own network
    /// configuration to provide.
    pub interface: String,
    /// Path persisting this node's mesh-identity MAC address across restarts,
    /// the same role [`TapConfig::mac_state_path`] plays for a TAP egress.
    /// This interface's own hardware MAC is unrelated to the node's mesh
    /// identity. Defaults to [`RawL2EgressConfig::default_mac_state_path`]
    /// when unset.
    #[serde(default)]
    pub mac_state_path: Option<String>,
}

impl RawL2EgressConfig {
    /// Where [`mac_state_path`](Self::mac_state_path) resolves to when unset:
    /// `/var/lib/wayfinder/<interface>.mac`, the same convention
    /// [`TapConfig::default_mac_state_path`] follows.
    pub fn default_mac_state_path(&self) -> String {
        format!("/var/lib/wayfinder/{}.mac", self.interface)
    }

    /// The effective path to persist/read this node's mesh-identity MAC at:
    /// the configured [`mac_state_path`](Self::mac_state_path), or
    /// [`RawL2EgressConfig::default_mac_state_path`] when unset.
    pub fn resolved_mac_state_path(&self) -> String {
        self.mac_state_path
            .clone()
            .unwrap_or_else(|| self.default_mac_state_path())
    }
}

/// Opt-in mesh authentication for this node.
///
/// When present, the node loads its cryptographic identity and membership
/// material from these files, signs the OGMs it emits, and drops incoming OGMs
/// that do not verify against the mesh trust anchor — segregating this mesh from
/// others sharing the medium.  When absent, the node runs unauthenticated (the
/// open, pre-auth behavior).  The files are produced by the enrollment portal.
///
/// Only [`seed_path`](Self::seed_path) is irreducible. The other two name
/// material that is a *function* of the mesh root key, so a node running in
/// [provider mode](ProviderConfig) already holds everything needed to compute
/// them and may leave both out — see
/// [`cert_path`](Self::cert_path). On a node that is not a provider they are
/// both required, because nothing on that node can derive them.
#[derive(Serialize, Deserialize, Debug)]
pub struct AuthConfig {
    /// Path to the node's 32-byte Ed25519 identity seed (raw bytes).  Keep this
    /// secret; it *is* the node's identity.
    pub seed_path: String,
    /// Path to the node's membership certificate (raw `MembershipCert` bytes,
    /// signed by the mesh root).
    ///
    /// Optional **only in provider mode**, where the node holds the root key
    /// that would sign this certificate anyway: leaving it out has the node
    /// self-issue its own administrator membership at startup, from
    /// [`ProviderConfig::root_seed_path`], rather than an operator minting the
    /// same bytes offline with `wayfinderctl cert issue --admin` and copying
    /// them in. The certificate is re-issued on every start, so it never ages
    /// out from under a long-lived authority.
    ///
    /// This grants the provider nothing it did not already have — custody of
    /// the root key *is* the ability to mint any certificate on the mesh,
    /// including this one — so the file was a copy of a decision the node was
    /// already trusted to make. Every other node still needs a certificate
    /// issued *to* it, which is why this is not optional there.
    #[serde(default)]
    pub cert_path: Option<String>,
    /// Path to the mesh trust anchor (raw `TrustAnchor` bytes: the mesh id and
    /// root public key the node verifies certificates against).
    ///
    /// Optional **only in provider mode**, for the same reason as
    /// [`cert_path`](Self::cert_path) and with less room for doubt: an anchor
    /// is a pure function of the root seed and the mesh id, both of which sit
    /// in [`ProviderConfig`], so the file can only ever agree with what the
    /// node computes or be wrong.
    #[serde(default)]
    pub trust_anchor_path: Option<String>,
}

/// End-to-end encryption settings. `encryption: {}` is enough.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EncryptionConfig {
    /// What happens to user data that cannot be encrypted.
    pub mode: EncryptionMode,
}

/// What happens to user data that cannot be encrypted (design 70 §7).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionMode {
    /// It is neither sent nor accepted.
    #[default]
    Strict,
    /// For upgrading a mesh: it goes plain to members that do not answer, and
    /// is accepted plain. A member that has encrypted is never sent plain again.
    Check,
}

/// Top-level configuration loaded from the YAML config file.
#[derive(Serialize, Deserialize, Debug)]
pub struct Config {
    /// Encrypt unicast between this node and other members end to end, on the
    /// interface it already has (design 70). Absent, the default, is off.
    /// Needs a membership certificate and a TAP egress.
    #[serde(default)]
    pub encryption: Option<EncryptionConfig>,
    /// The local host-facing Distribution Mechanism.
    ///
    /// If not specified, the behavior is based on the implementation.
    /// For example, in test mode it will just be an observable vector
    pub local_egress: Option<LocalDistributionMechanism>,
    /// Where this node persists its mesh-identity MAC when no
    /// [`local_egress`](Self::local_egress) names a device to derive the path
    /// from.
    ///
    /// Both egress kinds carry a `mac_state_path` of their own, so this field
    /// is the same override for the case where there is no device at all — a
    /// certificate authority serving only the management API. Ignored when an
    /// egress *is* configured: that egress's own setting (or its
    /// device-derived default) wins, so adding this field cannot move an
    /// existing node's already-written MAC. Defaults to
    /// [`Config::DEFAULT_MAC_STATE_PATH`].
    #[serde(default)]
    pub mac_state_path: Option<String>,
    /// The mesh interfaces this node participates on.
    #[serde(default)]
    pub links: Vec<LinkConfig>,
    /// Optional management-API server.
    #[serde(default)]
    pub server: Option<ServerConfig>,
    /// Optional opt-in mesh authentication.  Absent ⇒ unauthenticated.
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    /// Optional certificate-authority (provider) mode.  Absent ⇒ the node is a
    /// plain member and rejects enrollment requests.
    #[serde(default)]
    pub provider: Option<ProviderConfig>,
    /// Fail closed: when `true`, the router stays inert on the mesh (see
    /// [`CentralRouter::auth_locked`](crate::CentralRouter::auth_locked)) —
    /// processing, forwarding, delivering, and emitting nothing — until a
    /// valid membership cert is installed, whether via a startup `auth:`
    /// block or a later runtime `set-auth`. Defaults to `false`, preserving
    /// the historical behavior where a node with no cert yet still routes in
    /// the open, unauthenticated mode.
    #[serde(default)]
    pub require_auth: bool,
    /// Lazy cert distribution: when `true`, this node emits an 8-byte cert
    /// fingerprint ([`TvlvType::CertFp`](batman::wire::TvlvType::CertFp)) on
    /// its OGMs instead of the full membership cert, fetching the full cert
    /// on demand (see
    /// [`OgmAuth::augment_ogm_lazy`](crate::auth::OgmAuth::augment_ogm_lazy))
    /// — the dominant control-plane airtime saving on a slow link (e.g.
    /// LoRa). Defaults to `false` (today's behavior: a full cert on every
    /// OGM). Wire-incompatible with an un-upgraded auth node, so this is a
    /// flag-day cutover: upgrade every node on the mesh first, then flip
    /// this to `true` mesh-wide.
    #[serde(default)]
    pub lazy_cert_distribution: bool,
    /// Encrypt user data hop by hop (design 70 §7). Absent ⇒ off. A node with
    /// no certificate refuses to start with it set. Every node of the mesh
    /// needs it: one without it cannot read what an encrypting node sends.
    #[serde(default)]
    pub encryption: Option<EncryptionConfig>,
    /// Where this node records the security settings changed at runtime
    /// through the management API, so they are still in force after a restart:
    /// the fail-closed gate, lazy cert distribution, and an identity installed
    /// by `SetAuth`.
    ///
    /// Absent ⇒ runtime changes apply in memory only and are lost on restart
    /// (the historical behavior). Present ⇒ the file is read at startup and
    /// its values *override* the corresponding fields of this config, since
    /// they are the operator's more recent intent; a setting never changed at
    /// runtime keeps following the config, so editing this file stays
    /// meaningful, and deleting the state file returns the node wholly to it.
    ///
    /// The file carries the node's identity seed once one has been installed,
    /// so it is written owner-only. Keep it under `/var/lib` with the node's
    /// other generated state rather than beside the operator-authored config.
    #[serde(default)]
    pub runtime_state_path: Option<String>,
    /// Whether this node requires a disciplined system clock before it will
    /// make a credential decision. Defaults to `true`.
    ///
    /// Time is a trust input: it decides a certificate's validity window, when
    /// an invitation stops being redeemable, when a lockout lifts, how long a
    /// revocation is enforced, and which TOTP step a code belongs to. A node
    /// that booted before NTP reached it — the ordinary condition of a field
    /// mesh with no upstream — holds a clock that is *plausible* and hours
    /// wrong, which no existing sanity floor catches.
    ///
    /// While the host reports the clock undisciplined, every credential path
    /// fails closed and an alarm is raised. **Routing keeps working**: the
    /// router holds its own best-effort clock rather than the fail-closed
    /// sentinel, so it still judges peer certificate windows and still forwards.
    /// A node that refused to carry traffic because NTP was unreachable would
    /// be a self-inflicted outage, and on an authenticated mesh it would be a
    /// total partition — no peer verified, and none verifying this node.
    ///
    /// What the gate cannot rescue is a clock that is *badly* wrong rather than
    /// merely unattested: certificate windows cannot be judged against a time
    /// that is years out, whatever this setting says.
    ///
    /// Set `false` on a deliberately clock-less deployment — an isolated lab,
    /// or a host with no time daemon whose operator accepts the risk. Has no
    /// effect on a platform that exposes no NTP status (anything but Linux),
    /// where nothing is enforced either way and a startup warning says so.
    #[serde(default = "default_require_time_sync")]
    pub require_time_sync: bool,
    /// Largest estimated clock error, in microseconds, this node still treats
    /// as trustworthy. Absent ⇒ five seconds.
    ///
    /// Compared against the kernel's own `maxerror` bound, which grows between
    /// a time daemon's polls. The functional requirement is much looser than
    /// the default — a TOTP step is 30 s, a certificate window is hours — so
    /// the default is set by what does not *flap* rather than by what is barely
    /// sufficient. Lower it only with a reason; a bound near the true
    /// requirement toggles trust on a healthy node every poll interval.
    ///
    /// Ignored entirely when [`require_time_sync`](Self::require_time_sync) is
    /// `false`.
    #[serde(default)]
    pub max_clock_error_us: Option<u64>,
}

/// A node enforces clock discipline unless told otherwise: silence has to be
/// the safe posture, since the failure it prevents is silent too.
fn default_require_time_sync() -> bool {
    true
}

/// Hand-written rather than derived, because `#[derive(Default)]` would give
/// `require_time_sync` Rust's `bool` default (`false`) while `#[serde(default)]`
/// gives it `true`.
///
/// Two "defaults" for one field, disagreeing on a security posture, is a trap
/// worth the boilerplate: a caller reaching for `Config::default()` would get
/// the permissive node that no config file can produce. `defaults_agree` pins
/// the two together.
impl Default for Config {
    fn default() -> Self {
        Self {
            local_egress: None,
            encryption: None,
            mac_state_path: None,
            links: Vec::new(),
            server: None,
            auth: None,
            provider: None,
            require_auth: false,
            lazy_cert_distribution: false,
            encryption: None,
            runtime_state_path: None,
            require_time_sync: default_require_time_sync(),
            max_clock_error_us: None,
        }
    }
}

impl Config {
    /// Where a node with no [`local_egress`](Self::local_egress) and no
    /// [`mac_state_path`](Self::mac_state_path) persists its MAC:
    /// `/var/lib/wayfinder/node.mac`, following the same `/var/lib` convention
    /// as the per-device defaults, but named for the node rather than for a
    /// device it does not have.
    pub const DEFAULT_MAC_STATE_PATH: &'static str = "/var/lib/wayfinder/node.mac";

    /// The effective path this node persists its mesh-identity MAC at.
    ///
    /// A node's MAC *is* its mesh identity, so it has to survive a restart even
    /// when there is nothing to bridge: a certificate authority reached only
    /// over the management API has no TAP and no NIC, but the identity it signs
    /// with — and that its own certificate is bound to — must not change
    /// underneath the fleet on every reboot.
    ///
    /// A configured egress answers for itself, so an existing node keeps
    /// resolving to the file it already wrote; only with no egress at all does
    /// [`mac_state_path`](Self::mac_state_path) (else
    /// [`DEFAULT_MAC_STATE_PATH`](Self::DEFAULT_MAC_STATE_PATH)) apply.
    ///
    /// Only consulted when there is no identity keypair to derive a stable MAC
    /// from; see [`Keypair::derived_mac`](wayfinder_auth::Keypair::derived_mac).
    pub fn resolved_mac_state_path(&self) -> String {
        match &self.local_egress {
            Some(LocalDistributionMechanism::Tap(tap)) => tap.resolved_mac_state_path(),
            Some(LocalDistributionMechanism::RawL2Egress(cfg)) => cfg.resolved_mac_state_path(),
            None => self
                .mac_state_path
                .clone()
                .unwrap_or_else(|| String::from(Self::DEFAULT_MAC_STATE_PATH)),
        }
    }
}

/// Enables certificate-authority (provider) mode on a node: it holds the mesh
/// root key and serves enrollment (`SubmitCsr`/`GetTrustAnchor`/`RevokeNode`)
/// over the management API, so members can obtain certificates without the root
/// key ever leaving this node.
#[derive(Serialize, Deserialize, Debug)]
pub struct ProviderConfig {
    /// Path to the mesh root seed (32 raw bytes).  This is the mesh root of
    /// trust — keep it secret and only on the provider.
    pub root_seed_path: String,
    /// The mesh id this authority signs for.
    pub mesh_id: u32,
    /// Validity window length applied to issued certificates, in seconds.  Keep
    /// it short — passive expiry is the primary revocation mechanism.
    pub cert_ttl_secs: u64,
    /// Optional shared enrollment token.  When set, a CSR must present the
    /// matching value.
    ///
    /// A gate on *who may ask*, composed with — not an alternative to —
    /// [`auto_approve`](Self::auto_approve), which decides whether asking
    /// is enough.
    #[serde(default)]
    pub enrollment_token: Option<String>,
    /// Sign a submitted CSR on the spot (`true`) rather than parking it as
    /// *pending* until an operator approves it (`wayfinderctl provider requests
    /// approve`, or
    /// the dashboard's Security tab).
    ///
    /// Defaults to `false`, and the default is the point: omitting this field
    /// yields the closed posture. A provider signs membership certificates with
    /// the mesh root key, and a certificate lets its holder sign OGMs the mesh
    /// accepts, derive pairwise keys with any neighbour, and route — so what an
    /// unattended provider hands out is mesh segregation itself, the entire
    /// purpose of the trust anchor it signs with. Trust-on-first-use is a
    /// legitimate configuration for a closed lab or a simulation; what an
    /// operator should not be able to do is arrive at it by leaving a field out
    /// of a YAML file.
    ///
    /// Composes with [`enrollment_token`](Self::enrollment_token) rather than
    /// replacing it: with both set, a node must present the token *and* be
    /// admitted on submission; with a token and this left `false`, the token
    /// buys a place in the approval queue.
    ///
    /// Changeable at runtime through the management API by an authenticated
    /// admin, which is a deliberate act and stays allowed.
    #[serde(default)]
    pub auto_approve: bool,
    /// Permit a [`cert_ttl_secs`](Self::cert_ttl_secs) past
    /// [`MAX_CERT_TTL_SECS`].
    ///
    /// The cap exists because passive expiry is this design's *primary*
    /// revocation mechanism: a certificate lifetime measured in years is a mesh
    /// whose only remaining recall is an active revocation flood reaching every
    /// node. A simulation legitimately wants a certificate that outlives the
    /// simulation, so the escape exists — as a sentence in the config, not as
    /// an accident. Applies to a lifetime set through the management API too.
    #[serde(default)]
    pub allow_unbounded_cert_ttl: bool,
    /// How long a held CSR (pending, approved-but-uncollected, or a denial
    /// tombstone) survives before it is evicted, in seconds.  Eviction bounds
    /// the held-CSR table and frees a MAC for a fresh request after a stale one
    /// times out.  Defaults to one hour — long enough for a human operator to
    /// approve, short enough to keep the table small.
    #[serde(default = "default_pending_ttl_secs")]
    pub pending_ttl_secs: u64,
    /// Where the authority keeps its durable state — the issued-certificate
    /// log (with revocation status), held CSRs, accounts and invitations — so
    /// the impersonation guard, revocations, and pending operator approvals all
    /// survive a restart. When absent, state is in-memory only and a restart
    /// clears it.
    ///
    /// The state lives in a SQLite database beside this path, with its
    /// extension replaced by `.sqlite3` (`ca-state.json` → `ca-state.sqlite3`).
    /// The path itself names the JSON snapshot earlier versions kept: if one is
    /// there when the database is first created, it is imported and renamed to
    /// `<name>.imported`. A corrupt, foreign, or newer-than-known snapshot or
    /// database is refused at startup rather than silently treated as empty.
    #[serde(default)]
    pub state_path: Option<String>,
    /// Optional VPN coordination: where the Headscale server is, and the file
    /// holding the API key this node mints tunnel credentials with.
    ///
    /// Absent on every deployment that does not run one, which is the default
    /// — the VPN requests then answer "not configured" and enrollment proceeds
    /// exactly as it does today. VPN links are additive, never required.
    ///
    /// See [`HeadscaleConfig`] for what each field means and why the API key
    /// is a path rather than a value.
    #[serde(default)]
    pub headscale: Option<HeadscaleConfig>,
}

/// How this node reaches its VPN coordination server.
///
/// The API key is the reason this is a path and not a value: it can mint
/// credentials granting tunnel reachability, so it belongs in the same custody
/// tier as the mesh root seed and the enrollment token — read from a file mode
/// 0600 outside the Nix store, never inlined into a config that gets copied
/// around.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadscaleConfig {
    /// Base URL of the Headscale API (e.g. `https://vpn.example.net`).
    pub api_url: String,
    /// Path to a file containing the Headscale API key, and nothing else
    /// (surrounding whitespace is trimmed).
    pub api_key_path: String,
    /// Base URL handed to enrolling nodes as `--login-server`. Defaults to
    /// [`api_url`](Self::api_url) when absent, which is the common deployment;
    /// they differ when the API is reachable only on an admin-side address
    /// while nodes register against a public one.
    #[serde(default)]
    pub login_server: Option<String>,
    /// Tag applied to every preauth key this node mints, so an operator can
    /// tell wayfinder-enrolled peers apart from hand-registered ones in
    /// Headscale's own UI. Defaults to `tag:wayfinder-node`.
    #[serde(default = "default_node_tag")]
    pub node_tag: String,
    /// Lifetime of a minted preauth key, in seconds. Short by design: the key
    /// is spent within seconds of being handed over, and its whole risk profile
    /// is the window between minting and use.
    #[serde(default = "default_preauth_ttl_secs")]
    pub preauth_ttl_secs: u64,
}

/// Default [`HeadscaleConfig::node_tag`].
fn default_node_tag() -> String {
    String::from("tag:wayfinder-node")
}

/// Default [`HeadscaleConfig::preauth_ttl_secs`]: five minutes.
///
/// The key is minted mid-`wayfinderctl enroll` and spent by the `tailscale up`
/// on the next line, so this is already orders of magnitude more than the
/// happy path needs; what it buys is tolerance for a slow link, not for an
/// operator who walks away.
fn default_preauth_ttl_secs() -> u64 {
    300
}

/// The longest certificate lifetime a provider will issue for without
/// [`ProviderConfig::allow_unbounded_cert_ttl`]: 10 years.
///
/// Was 90 days, chosen against how the two revocation paths compose: passive
/// expiry is the primary one and the only one that needs no reachability, so
/// the cap is the worst-case delay before a node that must be removed is
/// removed by nothing happening. That reasoning has not changed, and it is
/// still the reason to pick a *short* lifetime — it is now guidance the
/// operator applies per device (`ApproveCsrRequest::cert_ttl_secs`) rather
/// than a ceiling the code imposes on every one of them.
///
/// The ceiling moved because the fleet is not uniform. A sensor bolted to a
/// structure for its service life and a laptop borrowed for an afternoon are
/// admitted through the same queue, and holding the first to a quarter meant
/// re-enrolling hardware that nobody can reach in order to preserve a recall
/// path that, for that hardware, was never going to be exercised either.
/// Ten years is long enough to cover a fixed installation and short enough to
/// still be a bound rather than a formality; past it, `allow_unbounded_cert_ttl`
/// remains the deliberate sentence in the config.
///
/// **Choosing a long lifetime is choosing to depend on the active flood.** A
/// certificate issued for years cannot be recalled by waiting, only by a
/// `RevokeNode` record reaching every node — which needs each of them
/// reachable. Prefer the shortest lifetime the device's access pattern
/// tolerates.
pub const MAX_CERT_TTL_SECS: u64 = 10 * 365 * 24 * 60 * 60;

/// The longest *session* certificate a provider will issue for without
/// [`ProviderConfig::allow_unbounded_cert_ttl`]: 90 days.
///
/// The same field on the same kind of certificate as [`MAX_CERT_TTL_SECS`],
/// held to a tighter bound because of who is on the other end of it. A device
/// certificate is long because the alternative is re-enrolling hardware nobody
/// can reach; a session belongs to a person signed in at a keyboard, where
/// nothing about the credential's usefulness argues for years and everything
/// about a lost laptop argues against it. An operator lengthening what a fixed
/// installation gets must not thereby lengthen what an administrator's browser
/// gets.
///
/// 90 days was the single cap both answered to before device lifetimes became
/// per-approval, so an account's lifetime is bounded exactly as it always was.
pub const MAX_SESSION_TTL_SECS: u64 = 90 * 24 * 60 * 60;

/// Default [`ProviderConfig::pending_ttl_secs`]: one hour.
fn default_pending_ttl_secs() -> u64 {
    3600
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full TAP config (address + netmask) round-trips through YAML.
    #[test]
    fn tap_config_with_address_parses() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
  ip_address: 10.0.0.1
  netmask: 255.255.255.0
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let Some(LocalDistributionMechanism::Tap(tap)) = config.local_egress else {
            panic!("expected a TAP egress");
        };
        assert_eq!(tap.ip_address, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(tap.netmask, Some(Ipv4Addr::new(255, 255, 255, 0)));
    }

    /// Encryption is off unless asked for, an empty block is strict, and a
    /// misspelt setting is refused.
    #[test]
    fn encryption_parses() {
        let parse = |y: &str| serde_yaml::from_str::<Config>(y).map(|c| c.encryption);
        assert_eq!(parse("links: []").unwrap(), None);
        let mode = |y: &str| parse(y).unwrap().unwrap().mode;
        assert_eq!(mode("encryption: {}"), EncryptionMode::Strict);
        assert_eq!(mode("encryption: {mode: strict}"), EncryptionMode::Strict);
        assert_eq!(mode("encryption: {mode: check}"), EncryptionMode::Check);
        assert!(parse("encryption: {mdoe: check}").is_err());
        assert!(parse("encryption: {mode: off}").is_err());
    }

    /// A raw-L2 egress config round-trips through YAML, and `mac_state_path`
    /// defaults to `None` when omitted.
    #[test]
    fn raw_l2_egress_config_parses() {
        let yaml = "\
local_egress:
  type: RawL2Egress
  interface: eth1
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let Some(LocalDistributionMechanism::RawL2Egress(cfg)) = config.local_egress else {
            panic!("expected a raw-L2 egress");
        };
        assert_eq!(cfg.interface, "eth1");
        assert_eq!(cfg.mac_state_path, None);
    }

    /// The IP/netmask are optional: a TAP config may omit them entirely.
    #[test]
    fn tap_config_without_address_parses() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let Some(LocalDistributionMechanism::Tap(tap)) = config.local_egress else {
            panic!("expected a TAP egress");
        };
        assert_eq!(tap.device_name, "wayfinder0");
        assert_eq!(tap.ip_address, None);
        assert_eq!(tap.netmask, None);
    }

    /// An address may be given without an explicit netmask; the binary falls
    /// back to [`TapConfig::DEFAULT_NETMASK`] in that case.
    #[test]
    fn encryption_is_off_unless_set_and_strict_unless_told() {
        let parse = |yaml| serde_yaml::from_str::<Config>(yaml).unwrap().encryption;
        assert_eq!(parse("{}"), None);
        let mode = |yaml| parse(yaml).map(|e| e.mode);
        assert_eq!(mode("encryption: {}"), Some(EncryptionMode::Strict));
        assert_eq!(
            mode("encryption: {mode: check}"),
            Some(EncryptionMode::Check)
        );
        assert!(serde_yaml::from_str::<Config>("encryption: {mdoe: check}").is_err());
    }

    #[test]
    fn tap_config_address_without_netmask_parses() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
  ip_address: 10.0.0.1
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let Some(LocalDistributionMechanism::Tap(tap)) = config.local_egress else {
            panic!("expected a TAP egress");
        };
        assert_eq!(tap.ip_address, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(tap.netmask, None);
        assert_eq!(TapConfig::DEFAULT_NETMASK, Ipv4Addr::new(255, 255, 255, 0));
    }

    /// An explicit `mtu` is parsed; when omitted it is `None` so the binary
    /// applies [`TapConfig::DEFAULT_MTU`].
    #[test]
    fn tap_config_mtu_parses() {
        let with = "\
local_egress:
  type: Tap
  device_name: wayfinder0
  mtu: 1280
";
        let Some(LocalDistributionMechanism::Tap(tap)) =
            serde_yaml::from_str::<Config>(with).unwrap().local_egress
        else {
            panic!("expected a TAP egress");
        };
        assert_eq!(tap.mtu, Some(1280));

        let without = "\
local_egress:
  type: Tap
  device_name: wayfinder0
";
        let Some(LocalDistributionMechanism::Tap(tap)) = serde_yaml::from_str::<Config>(without)
            .unwrap()
            .local_egress
        else {
            panic!("expected a TAP egress");
        };
        assert_eq!(tap.mtu, None);
    }

    /// The default TAP MTU must leave enough headroom that a full host frame,
    /// once wrapped in mesh encapsulation, fits a 1500-byte carrier — and the
    /// overhead literal must match the real header sizes so it can't drift.
    #[test]
    fn default_tap_mtu_leaves_encap_headroom() {
        use crate::auth::DIRECTED_TRAILER_LEN;
        use batman::wire::BatmanUnicastPacket;

        // Host Ethernet header (14) + LinkFrame header (14) + BATMAN unicast
        // header + auth trailer + a UDP/IPv4 underlay allowance (28).
        let real_overhead =
            14 + 14 + core::mem::size_of::<BatmanUnicastPacket>() + DIRECTED_TRAILER_LEN + 28;
        assert_eq!(
            TAP_ENCAP_OVERHEAD, real_overhead,
            "TAP_ENCAP_OVERHEAD drifted from the real wire header sizes"
        );

        // A host frame at the default MTU, fully wrapped, fits a 1500 carrier.
        const {
            assert!(TapConfig::DEFAULT_MTU as usize + TAP_ENCAP_OVERHEAD <= 1500);
            // And it must comfortably exceed the IPv6 minimum so the link is usable.
            assert!(TapConfig::DEFAULT_MTU >= 1280);
        }
    }

    /// An `auth` block parses into the cert/seed/anchor paths.
    #[test]
    fn config_with_auth_parses() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
auth:
  seed_path: /etc/wayfinder/seed
  cert_path: /etc/wayfinder/cert
  trust_anchor_path: /etc/wayfinder/anchor
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let auth = config.auth.expect("auth block present");
        assert_eq!(auth.seed_path, "/etc/wayfinder/seed");
        assert_eq!(auth.cert_path.as_deref(), Some("/etc/wayfinder/cert"));
        assert_eq!(
            auth.trust_anchor_path.as_deref(),
            Some("/etc/wayfinder/anchor")
        );
    }

    /// An `auth` block may name only the seed: the certificate and the trust
    /// anchor are both functions of the mesh root key, so a node in provider
    /// mode holds everything needed to derive them and need not be handed
    /// files carrying what it can compute.
    #[test]
    fn config_with_auth_seed_only_parses() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
auth:
  seed_path: /var/lib/wayfinder/identity.seed
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let auth = config.auth.expect("auth block present");
        assert_eq!(auth.seed_path, "/var/lib/wayfinder/identity.seed");
        assert_eq!(auth.cert_path, None);
        assert_eq!(auth.trust_anchor_path, None);
    }

    /// Auth is optional: a config without an `auth` block leaves it `None`
    /// (the unauthenticated default).
    #[test]
    fn config_without_auth_is_none() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.auth.is_none());
    }

    /// `require_auth` defaults to `false` (open/pre-auth behavior preserved)
    /// when omitted from the config.
    #[test]
    fn require_time_sync_defaults_to_true() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(
            config.require_time_sync,
            "a node nobody configured must enforce clock discipline: the failure it \
             prevents (credentials judged against a plausible-but-wrong clock) is silent"
        );
        assert_eq!(
            config.max_clock_error_us, None,
            "and takes the built-in bound"
        );
    }

    /// `Config::default()` and the serde defaults agree.
    ///
    /// They did not: `#[derive(Default)]` gave `require_time_sync` Rust's
    /// `bool` default while `#[serde(default)]` gave it `true`, so a caller
    /// reaching for `Config::default()` got a permissive node no config file
    /// could produce. Pinned because the next `#[serde(default = "...")]` field
    /// added here would reopen it silently.
    #[test]
    fn the_derived_and_serde_defaults_agree() {
        let from_yaml: Config = serde_yaml::from_str("{}").unwrap();
        let from_default = Config::default();
        assert_eq!(from_yaml.require_time_sync, from_default.require_time_sync);
        assert_eq!(from_yaml.require_auth, from_default.require_auth);
        assert_eq!(
            from_yaml.lazy_cert_distribution,
            from_default.lazy_cert_distribution
        );
        assert_eq!(
            from_yaml.max_clock_error_us,
            from_default.max_clock_error_us
        );
    }

    #[test]
    fn require_auth_defaults_to_false() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(!config.require_auth);
    }

    /// An explicit `require_auth: true` parses, so an operator can opt a node
    /// into failing closed (inert until a valid cert is installed).
    #[test]
    fn require_auth_true_parses() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
require_auth: true
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.require_auth);
    }

    /// `lazy_cert_distribution` defaults to `false` when absent, preserving
    /// today's behavior (a full cert on every OGM) unless explicitly opted
    /// into — the wire change is incompatible with un-upgraded auth nodes,
    /// so it must never turn on silently.
    #[test]
    fn lazy_cert_distribution_defaults_to_false() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(!config.lazy_cert_distribution);
    }

    /// An explicit `lazy_cert_distribution: true` parses.
    #[test]
    fn lazy_cert_distribution_true_parses() {
        let yaml = "\
local_egress:
  type: Tap
  device_name: wayfinder0
lazy_cert_distribution: true
";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.lazy_cert_distribution);
    }

    /// A link with no `features:` block is fully participating: every
    /// capability defaults to `true`, preserving the historical behavior.
    #[test]
    fn link_features_default_to_full_participation() {
        let yaml = "\
type: Test
switch_name: sw0
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        let f = link.features;
        assert!(f.tx_ogm && f.rx_ogm && f.tx_data && f.rx_data);
        assert!(
            f.tx_keepalive.is_none(),
            "keep-alive transmission is opt-in, off by default"
        );
        // The struct's own Default matches the serde-omitted result.
        let d = LinkFeatures::default();
        assert!(d.tx_ogm && d.rx_ogm && d.tx_data && d.rx_data);
        assert!(d.tx_keepalive.is_none());
    }

    /// Delivery tracking costs airtime on every hop, so a link tracks only when
    /// its config says so.
    #[test]
    fn link_features_track_data_only_when_asked() {
        let quiet: LinkFeatures = serde_yaml::from_str("tx_ogm: false").unwrap();
        assert!(!quiet.track_data);
        let tracked: LinkFeatures = serde_yaml::from_str("track_data: true").unwrap();
        assert!(tracked.track_data && tracked.tx_data);
    }

    /// A link's lowest class is unset unless named, and is one of `bulk`,
    /// `normal` or `urgent` (design 72 §3.2): `control` is not a user's class.
    #[test]
    fn link_features_tx_priority_min_parses() {
        use crate::class::TrafficClass;
        let unset: LinkFeatures = serde_yaml::from_str("tx_ogm: true").unwrap();
        assert_eq!(unset.tx_priority_min, None);
        for (name, class) in [
            ("bulk", TrafficClass::Bulk),
            ("normal", TrafficClass::Normal),
            ("urgent", TrafficClass::Urgent),
        ] {
            let f: LinkFeatures =
                serde_yaml::from_str(&format!("tx_priority_min: {name}")).unwrap();
            assert_eq!(f.tx_priority_min, Some(class));
        }
        assert!(serde_yaml::from_str::<LinkFeatures>("tx_priority_min: control").is_err());
    }

    /// A `features:` block naming `tx_keepalive` arms the heartbeat at the
    /// given cadence; an empty `{}` block falls back to the default interval.
    #[test]
    fn keepalive_config_parses_with_default_interval() {
        let yaml = "\
type: Test
switch_name: sw0
features:
  tx_keepalive:
    interval_ms: 2000
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        let ka = link
            .features
            .tx_keepalive
            .expect("tx_keepalive was configured");
        assert_eq!(ka.interval_ms, 2000);

        let yaml_default = "\
type: Test
switch_name: sw0
features:
  tx_keepalive: {}
";
        let link: LinkConfig = serde_yaml::from_str(yaml_default).unwrap();
        let ka = link.features.tx_keepalive.expect("tx_keepalive armed");
        assert_eq!(
            ka.interval_ms,
            crate::features::KeepAliveConfig::default_interval_ms()
        );
    }

    /// A partial `features:` block flips only the named flags; every unnamed
    /// capability stays `true`.  This is the ground-station-fronting-LoRa case:
    /// silence OGM *tx* on the link, keep everything else (still hears the edge
    /// nodes via `rx_ogm`, still bridges broadcasts).
    #[test]
    fn link_features_partial_override_flips_only_named() {
        let yaml = "\
type: Test
switch_name: sw0
features:
  tx_ogm: false
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        let f = link.features;
        assert!(!f.tx_ogm, "tx_ogm was explicitly disabled");
        assert!(f.rx_ogm, "unnamed flags stay on");
        assert!(f.tx_data && f.rx_data);
    }

    /// A fully specified `features:` block round-trips every flag, including the
    /// broadcast-only terminal-node and read-only-front shapes.
    #[test]
    fn link_features_full_specification_parses() {
        // Broadcast-only terminal node: no OGMs, but data flows both ways.
        let yaml = "\
type: Test
switch_name: sw0
features:
  tx_ogm: false
  rx_ogm: false
  tx_data: true
  rx_data: true
";
        let f = serde_yaml::from_str::<LinkConfig>(yaml).unwrap().features;
        assert!(!f.tx_ogm && !f.rx_ogm);
        assert!(f.tx_data && f.rx_data);

        // Read-only front: learns (rx_ogm) but transmits nothing (tx_data off),
        // still receives data to observe.
        let yaml = "\
type: Test
switch_name: sw0
features:
  tx_ogm: false
  rx_ogm: true
  tx_data: false
  rx_data: true
";
        let f = serde_yaml::from_str::<LinkConfig>(yaml).unwrap().features;
        assert!(!f.tx_ogm && f.rx_ogm && !f.tx_data && f.rx_data);
    }

    /// `speed` overrides the transport's own declaration, and is absent unless
    /// an operator sets it.
    #[test]
    fn link_speed_override_parses() {
        let link = |extra: &str| {
            serde_yaml::from_str::<LinkConfig>(&format!("type: Test\nswitch_name: sw0\n{extra}"))
        };
        assert_eq!(link("").unwrap().speed, None);
        assert_eq!(link("speed: slow\n").unwrap().speed, Some(LinkSpeed::Slow));
        assert_eq!(link("speed: fast\n").unwrap().speed, Some(LinkSpeed::Fast));
        assert!(link("speed: quick\n").is_err());
    }

    /// A misspelled gate key under `features:` is a hard parse error, not a
    /// silent no-op — otherwise a typo (`tx_ogmm`) would leave the gate at its
    /// participating default and fail open (the node keeps flooding OGMs onto a
    /// link it was meant to silence). Guarded by `deny_unknown_fields`.
    #[test]
    fn link_features_rejects_unknown_key() {
        let yaml = "\
type: Test
switch_name: sw0
features:
  tx_ogmm: false
";
        let err = serde_yaml::from_str::<LinkConfig>(yaml).unwrap_err();
        assert!(
            err.to_string().contains("tx_ogmm") || err.to_string().contains("unknown field"),
            "expected an unknown-field error, got: {err}"
        );
    }

    /// A misspelled key under `tx_keepalive:` is a hard parse error too, not
    /// a silent fall-back to the default interval — the same
    /// `deny_unknown_fields` reasoning as `link_features_rejects_unknown_key`.
    #[test]
    fn keepalive_config_rejects_unknown_key() {
        let yaml = "\
type: Test
switch_name: sw0
features:
  tx_keepalive:
    intervall_ms: 2000
";
        let err = serde_yaml::from_str::<LinkConfig>(yaml).unwrap_err();
        assert!(
            err.to_string().contains("intervall_ms") || err.to_string().contains("unknown field"),
            "expected an unknown-field error, got: {err}"
        );
    }

    /// A `Rylr998` link transport parses its serial/radio parameters, and
    /// `baud_rate` defaults to the module's factory rate when omitted.
    #[test]
    fn rylr998_link_transport_parses_with_default_baud_rate() {
        let yaml = "\
type: Rylr998
device: /dev/ttyUSB0
address: 1
network_id: 18
spreading_factor: 7
bandwidth_khz: 125
coding_rate_denominator: 5
preamble: 15
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        let LinkTransport::Rylr998 {
            device,
            baud_rate,
            address,
            network_id,
            spreading_factor,
            bandwidth_khz,
            coding_rate_denominator,
            preamble,
        } = link.transport
        else {
            panic!("expected a Rylr998 link transport");
        };
        assert_eq!(device, "/dev/ttyUSB0");
        assert_eq!(baud_rate, 115_200);
        assert_eq!(address, 1);
        assert_eq!(network_id, 18);
        assert_eq!(spreading_factor, 7);
        assert_eq!(bandwidth_khz, 125);
        assert_eq!(coding_rate_denominator, 5);
        assert_eq!(preamble, 15);
    }

    /// An explicit `baud_rate` overrides the factory-rate default.
    #[test]
    fn rylr998_link_transport_parses_explicit_baud_rate() {
        let yaml = "\
type: Rylr998
device: /dev/ttyUSB0
baud_rate: 57600
address: 1
network_id: 18
spreading_factor: 7
bandwidth_khz: 125
coding_rate_denominator: 5
preamble: 15
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        let LinkTransport::Rylr998 { baud_rate, .. } = link.transport else {
            panic!("expected a Rylr998 link transport");
        };
        assert_eq!(baud_rate, 57_600);
    }

    /// A `Ble` link transport needs no keys at all: the adapter defaults to
    /// the host's default BlueZ adapter, the per-fragment dwell to a value
    /// that outlasts BlueZ's own advertising interval, and the send mode to
    /// legacy-only — the one setting that depends on nothing about a peer's
    /// radio, so an omitted field never makes a node inaudible to its mesh.
    #[test]
    fn ble_link_transport_parses_with_all_defaults() {
        let link: LinkConfig = serde_yaml::from_str("type: Ble\n").unwrap();
        let LinkTransport::Ble {
            adapter,
            advertise_dwell_ms,
            send_mode,
        } = link.transport
        else {
            panic!("expected a Ble link transport");
        };
        assert_eq!(send_mode, BleSendMode::Legacy);
        assert_eq!(adapter, None);
        assert_eq!(
            advertise_dwell_ms,
            LinkTransport::default_ble_advertise_dwell_ms()
        );
    }

    /// Both `Ble` fields are overridable, so a node with several controllers
    /// can pin one and tune its airtime.
    #[test]
    fn ble_link_transport_parses_explicit_adapter_and_dwell() {
        let yaml = "\
type: Ble
adapter: hci1
advertise_dwell_ms: 250
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        let LinkTransport::Ble {
            adapter,
            advertise_dwell_ms,
            ..
        } = link.transport
        else {
            panic!("expected a Ble link transport");
        };
        assert_eq!(adapter.as_deref(), Some("hci1"));
        assert_eq!(advertise_dwell_ms, 250);
    }

    /// An operator-supplied `name:` is what the interface is called, verbatim.
    #[test]
    fn link_name_is_taken_from_config() {
        let yaml = "\
type: Ble
name: rooftop-ble
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(link.name.as_deref(), Some("rooftop-ble"));
        assert_eq!(link.interface_name(3), "rooftop-ble");
    }

    /// A link with no `name:` still gets a label, derived from its transport
    /// kind plus its index — so an unnamed config reads as `udp0`/`lora1` in the
    /// UI rather than as a bare number, and two links of the same kind stay
    /// distinguishable.
    #[test]
    fn unnamed_link_falls_back_to_transport_kind_and_index() {
        let link: LinkConfig = serde_yaml::from_str("type: Ble\n").unwrap();
        assert_eq!(link.name, None);
        assert_eq!(link.interface_name(0), "ble0");
        assert_eq!(link.interface_name(2), "ble2");
    }

    /// Every transport kind has a distinct short label; a fallback name must not
    /// collide between two links of different kinds at different indices.
    #[test]
    fn transport_kinds_are_distinct() {
        let kinds = [
            LinkTransport::Udp {
                bind_addr: "127.0.0.1:1".parse().unwrap(),
                remote_addr: "127.0.0.1:2".parse().unwrap(),
            }
            .kind(),
            LinkTransport::UdpMulti {
                bind_addr: "127.0.0.1:1".parse().unwrap(),
                discovery_addr: Some("127.0.0.1:2".parse().unwrap()),
                multicast_interface: None,
            }
            .kind(),
            LinkTransport::RawIp {
                bind_addr: Ipv4Addr::LOCALHOST.into(),
                remote_addr: Ipv4Addr::LOCALHOST.into(),
                protocol: 253,
            }
            .kind(),
            LinkTransport::RawL2 {
                interface: "eth0".into(),
                ethertype: 0x4305,
            }
            .kind(),
            LinkTransport::Ble {
                adapter: None,
                advertise_dwell_ms: 150,
                send_mode: BleSendMode::Legacy,
            }
            .kind(),
            LinkTransport::Test {
                switch_name: "s".into(),
            }
            .kind(),
        ];
        let mut seen = Vec::new();
        for k in kinds {
            assert!(!k.is_empty(), "every kind has a label");
            assert!(!seen.contains(&k), "kind label {k} is not unique");
            seen.push(k);
        }
    }

    /// A blank `name:` is treated as no name at all, rather than producing an
    /// interface the UI renders as an empty cell.
    #[test]
    fn blank_link_name_falls_back() {
        let yaml = "\
type: Ble
name: \"\"
";
        let link: LinkConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(link.interface_name(1), "ble1");
    }

    /// A node with no local egress still needs a stable mesh-identity MAC, so
    /// the path resolves to a device-independent default rather than having no
    /// answer at all. This is the certificate-authority posture: no TAP and no
    /// raw-L2 NIC to name the file after, but still an identity to keep across
    /// restarts.
    #[test]
    fn mac_state_path_without_an_egress_uses_the_node_default() {
        let config = Config::default();
        assert_eq!(
            config.resolved_mac_state_path(),
            "/var/lib/wayfinder/node.mac"
        );
    }

    /// A node with no egress can still say where its MAC lives — the same
    /// override both egress kinds already offer, which without this field is
    /// reachable only by configuring an egress the node does not want.
    #[test]
    fn mac_state_path_without_an_egress_honours_the_top_level_override() {
        let config = Config {
            mac_state_path: Some("/run/wayfinder/node.mac".into()),
            ..Config::default()
        };
        assert_eq!(config.resolved_mac_state_path(), "/run/wayfinder/node.mac");
    }

    /// The top-level override applies only where there is no device to name
    /// the file after: an egress's own `mac_state_path` (or its
    /// device-derived default) still wins, so adding the field cannot silently
    /// move an existing node's already-written MAC.
    #[test]
    fn an_egress_outranks_the_top_level_mac_state_path() {
        let config = Config {
            local_egress: Some(LocalDistributionMechanism::Tap(TapConfig {
                device_name: "wayfinder0".into(),
                ip_address: None,
                netmask: None,
                mtu: None,
                mac_state_path: None,
            })),
            mac_state_path: Some("/run/wayfinder/node.mac".into()),
            ..Config::default()
        };
        assert_eq!(
            config.resolved_mac_state_path(),
            "/var/lib/wayfinder/wayfinder0.mac"
        );
    }

    /// With a TAP egress the path stays named after the device, so an existing
    /// node's persisted MAC keeps resolving to the file it already wrote.
    #[test]
    fn mac_state_path_follows_a_tap_egress() {
        let egress = LocalDistributionMechanism::Tap(TapConfig {
            device_name: "wayfinder0".into(),
            ip_address: None,
            netmask: None,
            mtu: None,
            mac_state_path: None,
        });
        assert_eq!(
            Config {
                local_egress: Some(egress),
                ..Config::default()
            }
            .resolved_mac_state_path(),
            "/var/lib/wayfinder/wayfinder0.mac"
        );
    }

    /// Likewise for a raw-L2 egress, named after the NIC it binds.
    #[test]
    fn mac_state_path_follows_a_raw_l2_egress() {
        let egress = LocalDistributionMechanism::RawL2Egress(RawL2EgressConfig {
            interface: "eth1".into(),
            mac_state_path: None,
        });
        assert_eq!(
            Config {
                local_egress: Some(egress),
                ..Config::default()
            }
            .resolved_mac_state_path(),
            "/var/lib/wayfinder/eth1.mac"
        );
    }

    /// An explicitly configured path wins over every default.
    #[test]
    fn mac_state_path_honours_an_explicit_override() {
        let egress = LocalDistributionMechanism::Tap(TapConfig {
            device_name: "wayfinder0".into(),
            ip_address: None,
            netmask: None,
            mtu: None,
            mac_state_path: Some("/run/wayfinder/mac".into()),
        });
        assert_eq!(
            Config {
                local_egress: Some(egress),
                ..Config::default()
            }
            .resolved_mac_state_path(),
            "/run/wayfinder/mac"
        );
    }
}
