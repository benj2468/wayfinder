//! The computed addresses of design 70 §3.6: a hash of a node's identity key,
//! so nobody else can take one.

use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use blake2::Blake2s256;
use blake2::Digest;
use wayfinder_auth::COMPUTED_IPV4_BITS;
use wayfinder_auth::address_hash;
use wayfinder_auth::computed_ipv4_host;

/// Domain-separation label of the prefix every computed address shares.
const PREFIX_LABEL: &[u8] = b"wayfinder-tunnel-prefix-v1";

/// Length of the prefix every computed address shares, in bits.
pub const PREFIX_LEN: u8 = 48;

/// The address of the node whose Ed25519 identity key is `ed_pubkey`: the same
/// after a restart and in every mesh that identity joins.
pub fn computed_address(ed_pubkey: &[u8; 32]) -> Ipv6Addr {
    let mut octets = prefix();
    octets[6..].copy_from_slice(&address_hash(ed_pubkey)[..10]);
    Ipv6Addr::from(octets)
}

/// Length of the prefix of the computed IPv4 range, in bits.
pub const IPV4_PREFIX_LEN: u8 = 32 - COMPUTED_IPV4_BITS as u8;

/// The bits of an IPv4 address that name the range rather than the node.
const RANGE_MASK: u32 = u32::MAX << COMPUTED_IPV4_BITS;

/// The IPv4 address of the node whose identity key is `ed_pubkey`, in the
/// range (`/10`, see [`IPV4_PREFIX_LEN`]) that `range` is in.
pub fn computed_ipv4(range: Ipv4Addr, ed_pubkey: &[u8; 32]) -> Ipv4Addr {
    ((u32::from(range) & RANGE_MASK) | computed_ipv4_host(ed_pubkey)).into()
}

/// As [`computed_ipv4`], or `None` where that is the range's network or
/// broadcast address, which no node can hold.
pub(crate) fn member_ipv4(range: Ipv4Addr, ed_pubkey: &[u8; 32]) -> Option<Ipv4Addr> {
    let a = computed_ipv4(range, ed_pubkey);
    let host = u32::from(a) & !RANGE_MASK;
    (host != 0 && host != !RANGE_MASK).then_some(a)
}

/// The first address of the computed range that `a` would be in.
pub fn computed_range_start(a: Ipv4Addr) -> Ipv4Addr {
    (u32::from(a) & RANGE_MASK).into()
}

/// Whether `a` is in the range of computed addresses that starts at `range`.
pub(crate) fn in_ipv4_range(range: Ipv4Addr, a: Ipv4Addr) -> bool {
    computed_range_start(a) == computed_range_start(range)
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
