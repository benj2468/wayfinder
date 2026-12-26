//! A node's two tunnel addresses, both computed from its keys, so no node is
//! ever told another's.

use std::net::Ipv6Addr;

use blake2::Blake2s256;
use blake2::Digest;
use interfaces::frame::Mac;

/// Domain-separation label of the prefix every tunnel address shares.
const PREFIX_LABEL: &[u8] = b"wayfinder-tunnel-prefix-v1";
/// Domain-separation label of a node's own part of its tunnel address.
const ADDR_LABEL: &[u8] = b"wayfinder-tunnel-addr-v1";

/// Length of the prefix every tunnel address shares, in bits.
pub const PREFIX_LEN: u8 = 48;

/// The prefix every tunnel address shares: a private range (RFC 4193) whose 40
/// "random" bits are a fixed hash, so all nodes agree on it.
pub fn tunnel_prefix() -> Ipv6Addr {
    let digest = Blake2s256::digest(PREFIX_LABEL);
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..6].copy_from_slice(&digest[..5]);
    Ipv6Addr::from(octets)
}

/// The address a node has inside the tunnel, from its Ed25519 identity key.
///
/// The same after a restart and in every mesh the identity joins. WireGuard
/// only accepts a packet whose source is the address its peer was given, so
/// taking over another node's would need a certified key whose hash matches
/// all 80 bits.
pub fn tunnel_address(ed_pubkey: &[u8; 32]) -> Ipv6Addr {
    let mut h = Blake2s256::new();
    h.update(ADDR_LABEL);
    h.update(ed_pubkey);
    let digest = h.finalize();
    let mut octets = tunnel_prefix().octets();
    octets[6..].copy_from_slice(&digest[..10]);
    Ipv6Addr::from(octets)
}

/// The link-local address `mac` has on the mesh's TAP, where its WireGuard
/// listens: `fe80::` and the EUI-64 form of the MAC, as Linux derives it.
pub fn link_local(mac: Mac) -> Ipv6Addr {
    let m = mac.0;
    Ipv6Addr::from([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        m[0] ^ 0x02,
        m[1],
        m[2],
        0xff,
        0xfe,
        m[3],
        m[4],
        m[5],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder_auth::Keypair;

    /// Every node computes every other's address, so a change to either label
    /// or layout silently splits old nodes from new ones. Computed separately,
    /// with Python's `hashlib.blake2s`.
    #[test]
    fn addresses_are_pinned() {
        assert_eq!(tunnel_prefix().to_string(), "fd21:a70d:469e::");
        assert_eq!(
            tunnel_address(&Keypair::from_seed(&[1; 32]).ed_pubkey()).to_string(),
            "fd21:a70d:469e:c445:4663:72a4:d1e1:b91"
        );
    }

    /// Two identities get two addresses, both inside the shared prefix.
    #[test]
    fn addresses_differ_inside_one_prefix() {
        let a = tunnel_address(&[1; 32]);
        let b = tunnel_address(&[2; 32]);
        assert_ne!(a, b);
        assert_eq!(a.octets()[..6], tunnel_prefix().octets()[..6]);
        assert_eq!(b.octets()[..6], tunnel_prefix().octets()[..6]);
    }

    /// The example of RFC 4291 appendix A, with its universal bit flipped.
    #[test]
    fn link_local_is_the_kernels_eui64_form() {
        let mac = Mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x0a]);
        assert_eq!(link_local(mac).to_string(), "fe80::11:22ff:fe33:440a");
    }
}
