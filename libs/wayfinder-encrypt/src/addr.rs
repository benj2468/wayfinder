//! The computed IPv6 address of design 70 §3.6: a hash of a node's identity
//! key, so nobody else can take it.

use std::net::Ipv6Addr;

use blake2::Blake2s256;
use blake2::Digest;

/// The `/48` every computed address shares, `fd21:a70d:469e::`: a private range
/// (RFC 4193) whose 40 "random" bits are the first five bytes of
/// `Blake2s256("wayfinder-tunnel-prefix-v1")`, so all nodes agree on it. A
/// constant, not computed, because it never changes; a test pins the derivation.
const PREFIX: [u8; 6] = [0xfd, 0x21, 0xa7, 0x0d, 0x46, 0x9e];
/// Domain-separation label of a node's own part of its address.
const ADDR_LABEL: &[u8] = b"wayfinder-tunnel-addr-v1";

/// Length of the prefix every computed address shares, in bits.
pub const PREFIX_LEN: u8 = 48;

/// The address of the node whose Ed25519 identity key is `ed_pubkey`: the same
/// after a restart and in every mesh that identity joins.
pub fn computed_address(ed_pubkey: &[u8; 32]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[..6].copy_from_slice(&PREFIX);
    let mut h = Blake2s256::new();
    h.update(ADDR_LABEL);
    h.update(ed_pubkey);
    octets[6..].copy_from_slice(&h.finalize()[..10]);
    Ipv6Addr::from(octets)
}

/// Whether `a` is in the range of computed addresses.
pub fn is_computed(a: Ipv6Addr) -> bool {
    a.octets()[..6] == PREFIX
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constant is the hash the design names, so nobody can shift it by hand.
    #[test]
    fn the_prefix_is_its_labels_hash() {
        let digest = Blake2s256::digest(b"wayfinder-tunnel-prefix-v1");
        assert_eq!(PREFIX[0], 0xfd);
        assert_eq!(PREFIX[1..], digest[..5]);
    }
}
