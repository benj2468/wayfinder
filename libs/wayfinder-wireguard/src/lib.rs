//! WireGuard between mesh members, set up from the certificates they already
//! hold (design 70).
//!
//! The kernel does the encryption. This crate decides which peers it should
//! have, and changes them as the mesh's membership changes:
//!
//! - [`addr`] works out both of a node's addresses from its keys.
//! - [`Orchestrator`] compares the members the router knows with the peers the
//!   kernel holds, and applies the difference through a [`Kernel`].
//! - [`LinuxKernel`] is that trait over netlink.
//!
//! Nothing here sends a mesh message. A certificate already carries the
//! X25519 key WireGuard needs, and every node already holds the certificate of
//! every member whose adverts it accepts.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod addr;
mod orchestrator;
pub use orchestrator::HandshakeStamp;
pub use orchestrator::Kernel;
pub use orchestrator::MAX_PEERS;
pub use orchestrator::Member;
pub use orchestrator::MeshView;
pub use orchestrator::Orchestrator;
pub use orchestrator::OwnIdentity;
pub use orchestrator::Peer;
pub use orchestrator::SESSION_LIFETIME;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::LinuxKernel;
#[cfg(target_os = "linux")]
pub use linux::SetupError;
#[cfg(target_os = "linux")]
pub use linux::TunnelConfig;

/// What a tunnel's MTU is below its TAP's: the IPv6 (40), UDP (8) and
/// WireGuard (32) headers around each packet.
pub const TUNNEL_OVERHEAD: u16 = 40 + 8 + 32;

/// The smallest TAP MTU a tunnel fits in. IPv6 needs 1,280 bytes inside it, and
/// Linux turns IPv6 off on an interface with less.
pub const MIN_TAP_MTU: u16 = 1280 + TUNNEL_OVERHEAD;
