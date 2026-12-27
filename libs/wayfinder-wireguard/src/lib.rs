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

/// The smallest MTU a tunnel can have: IPv6's minimum, below which Linux turns
/// IPv6 off on an interface.
pub const MIN_TUNNEL_MTU: u16 = 1280;

/// The smallest TAP MTU a tunnel fits in.
pub const MIN_TAP_MTU: u16 = MIN_TUNNEL_MTU + TUNNEL_OVERHEAD;

/// Why a tunnel cannot have the MTU asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MtuError {
    /// No tunnel fits in a TAP this small.
    #[error("the TAP's MTU is {0}, and a WireGuard tunnel needs at least {MIN_TAP_MTU}")]
    TapTooSmall(u16),
    /// The MTU set for the tunnel is not one it can have.
    #[error("the tunnel's mtu is set to {wanted}, and must be from {MIN_TUNNEL_MTU} to {max}")]
    OutOfRange {
        /// The MTU asked for.
        wanted: u16,
        /// The largest that fits the TAP.
        max: u16,
    },
}

/// The tunnel's MTU over a TAP of `tap_mtu`: `wanted`, or the largest that fits.
pub fn tunnel_mtu(tap_mtu: u16, wanted: Option<u16>) -> Result<u16, MtuError> {
    if tap_mtu < MIN_TAP_MTU {
        return Err(MtuError::TapTooSmall(tap_mtu));
    }
    let max = tap_mtu - TUNNEL_OVERHEAD;
    match wanted {
        None => Ok(max),
        Some(wanted) if (MIN_TUNNEL_MTU..=max).contains(&wanted) => Ok(wanted),
        Some(wanted) => Err(MtuError::OutOfRange { wanted, max }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tunnels_mtu_fits_both_ipv6_and_the_tap() {
        assert_eq!(tunnel_mtu(1411, None), Ok(1331));
        assert_eq!(tunnel_mtu(1360, None), Ok(1280));
        assert_eq!(tunnel_mtu(1359, None), Err(MtuError::TapTooSmall(1359)));
        assert_eq!(tunnel_mtu(1411, Some(1280)), Ok(1280));
        assert_eq!(tunnel_mtu(1411, Some(1331)), Ok(1331));
        for wanted in [1279, 1332] {
            assert_eq!(
                tunnel_mtu(1411, Some(wanted)),
                Err(MtuError::OutOfRange { wanted, max: 1331 })
            );
        }
    }
}
