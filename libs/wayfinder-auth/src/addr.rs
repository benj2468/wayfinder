//! What the computed tunnel addresses of design 70 §3.6 are made of: a hash of
//! a node's identity key. Here, so that the node that takes an address and the
//! authority that refuses a taken one compute it the same way.

use blake2::Blake2s256;
use blake2::Digest;

/// Domain-separation label of [`address_hash`].
const ADDR_LABEL: &[u8] = b"wayfinder-tunnel-addr-v1";

/// Bits of a computed IPv4 address that come from the key.
pub const COMPUTED_IPV4_BITS: u32 = 22;

/// The hash of an identity key that both computed addresses are cut from.
pub fn address_hash(ed_pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(ADDR_LABEL);
    h.update(ed_pubkey);
    h.finalize().into()
}

/// The part of `ed_pubkey`'s computed IPv4 address that comes from the key:
/// [`COMPUTED_IPV4_BITS`] bits of [`address_hash`]. The rest is the operator's
/// range. Two keys can share them, so the authority refuses the second.
pub fn computed_ipv4_host(ed_pubkey: &[u8; 32]) -> u32 {
    let h = address_hash(ed_pubkey);
    u32::from_be_bytes([h[0], h[1], h[2], h[3]]) >> (32 - COMPUTED_IPV4_BITS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keypair;

    #[test]
    fn a_computed_ipv4_host_is_22_bits_of_the_key() {
        let host = |seed| computed_ipv4_host(&Keypair::from_seed(&[seed; 32]).ed_pubkey());
        assert!((0..64).all(|s| host(s) < 1 << COMPUTED_IPV4_BITS));
        assert_eq!(host(1), host(1));
        assert_ne!(host(1), host(2));
        // The high bits are used too.
        assert!((0..64).any(|s| host(s) >= 1 << (COMPUTED_IPV4_BITS - 1)));
    }
}
