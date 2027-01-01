//! The computed IPv6 address of design 70 §3.6: a hash of a node's identity
//! key, so nobody else can take it.

use std::net::Ipv6Addr;

use blake2::Blake2s256;
use blake2::Digest;

/// Domain-separation label of the prefix every computed address shares.
const PREFIX_LABEL: &[u8] = b"wayfinder-tunnel-prefix-v1";
/// Domain-separation label of a node's own part of its address.
const ADDR_LABEL: &[u8] = b"wayfinder-tunnel-addr-v1";

/// Length of the prefix every computed address shares, in bits.
pub const PREFIX_LEN: u8 = 48;

/// The address of the node whose Ed25519 identity key is `ed_pubkey`: the same
/// after a restart and in every mesh that identity joins.
pub fn computed_address(ed_pubkey: &[u8; 32]) -> Ipv6Addr {
    let mut octets = prefix();
    let mut h = Blake2s256::new();
    h.update(ADDR_LABEL);
    h.update(ed_pubkey);
    octets[6..].copy_from_slice(&h.finalize()[..10]);
    Ipv6Addr::from(octets)
}

/// Whether `a` is in the range of computed addresses.
pub fn is_computed(a: Ipv6Addr) -> bool {
    a.octets()[..6] == prefix()[..6]
}

/// A private range (RFC 4193) whose 40 "random" bits are a fixed hash, so all
/// nodes agree on it.
fn prefix() -> [u8; 16] {
    let digest = Blake2s256::digest(PREFIX_LABEL);
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..6].copy_from_slice(&digest[..5]);
    octets
}
