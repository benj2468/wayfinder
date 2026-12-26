//! Per-boot session entropy for the next-hop challenge nonce (design 51).
//!
//! A challenge nonce is a PRF of a key and a counter. Both used to be the same
//! in every session — the key is a function of the persisted identity seed,
//! and the counter starts at zero whenever auth state is built — so a node's
//! `k`-th challenge to a neighbour carried the same nonce after every restart,
//! and an answer recorded in one session proved the neighbour again in the
//! next (wf-qnp6). [`SessionEntropy`] is the per-boot randomness that makes
//! the key differ across sessions.

use crate::pairwise::frame_tag;

/// Length of a [`SessionEntropy`] draw, in bytes.
pub const SESSION_ENTROPY_LEN: usize = 32;

/// Domain separation for [`SessionEntropy::session_key`], so the session key
/// can never collide with any other `frame_tag` this node computes under its
/// own nonce key.
const SESSION_KEY_DOMAIN: &[u8] = b"wf-nonce-session-v1";

/// Domain separation for [`SessionEntropy::boot_id`], which is public.
const BOOT_ID_DOMAIN: &[u8] = b"wf-boot-id-v1";

/// 32 bytes drawn from a hardware or OS random source once per boot.
///
/// Never derive this from the identity seed or anything persisted: its only
/// job is to differ between two boots of the same identity. A board draws it
/// from its TRNG after that TRNG's own error checks pass (design 27 §4.1's
/// rules); a host draws it from the OS.
///
/// Deliberately not `Clone`, `Copy`, `Default` or `Debug`: it is moved into
/// the router once and nothing needs to see or duplicate it. The bytes leave
/// only through [`session_key`](Self::session_key), and four bytes of a hash of
/// them through [`boot_id`](Self::boot_id).
pub struct SessionEntropy([u8; SESSION_ENTROPY_LEN]);

impl SessionEntropy {
    /// Wrap bytes the caller drew from a true random source.
    ///
    /// The type cannot check where they came from. A constant here does not
    /// break the nonce within a session, but it makes sessions repeat each
    /// other's nonces again, which is the bug this type exists to fix.
    pub fn from_random_bytes(bytes: [u8; SESSION_ENTROPY_LEN]) -> Self {
        Self(bytes)
    }

    /// Draw from the OS RNG. Host only.
    ///
    /// # Panics
    ///
    /// If the OS RNG is unavailable — the same stance as
    /// [`Keypair::generate_seed`](crate::Keypair::generate_seed): a host node
    /// with no entropy has nothing safe to fall back to.
    #[cfg(feature = "std")]
    #[expect(
        clippy::expect_used,
        reason = "a host with a broken OS RNG has no safe fallback, and running on predictable nonces is the bug this type fixes"
    )]
    pub fn from_os_rng() -> Self {
        let mut bytes = [0u8; SESSION_ENTROPY_LEN];
        getrandom::getrandom(&mut bytes).expect("OS RNG unavailable");
        Self(bytes)
    }

    /// The session's nonce PRF key, given the node's long-lived nonce key
    /// (`X25519(own secret, own public)`).
    ///
    /// Two [`frame_tag`]s under `node_key` over the entropy, at counters 0 and
    /// 1, concatenated (design 51 §4.2): `frame_tag` is the keyed BLAKE2s PRF
    /// every nonce here already uses, and it yields 16 bytes where a key
    /// needs 32. Keyed by `node_key`, so only the holder of the node's secret
    /// can compute it, as before; over the entropy, so two boots differ.
    pub fn session_key(&self, node_key: &[u8; 32]) -> [u8; 32] {
        let mut key = [0u8; 32];
        let (lo, hi) = key.split_at_mut(16);
        lo.copy_from_slice(&frame_tag(node_key, 0, SESSION_KEY_DOMAIN, &self.0));
        hi.copy_from_slice(&frame_tag(node_key, 1, SESSION_KEY_DOMAIN, &self.0));
        key
    }

    /// A number for this boot that is not a secret: a management client uses it
    /// to notice that the node restarted. It shows nothing useful about the
    /// entropy, being 32 bits of a [`frame_tag`] over all 256 of it.
    pub fn boot_id(&self) -> u32 {
        let tag = frame_tag(&[0u8; 32], 0, BOOT_ID_DOMAIN, &self.0);
        u32::from_le_bytes([tag[0], tag[1], tag[2], tag[3]])
    }
}

#[cfg(test)]
mod tests {
    //! The session key is a derivation with no RFC behind it, so its shape is
    //! pinned here to design 51 §4.2: two `frame_tag`s under the node's own
    //! nonce key, over the entropy, at counters 0 and 1.

    use super::*;
    use crate::frame_tag;

    #[test]
    fn the_session_key_is_two_frame_tags_over_the_entropy() {
        let base = [7u8; 32];
        let entropy = SessionEntropy::from_random_bytes([9u8; 32]);

        let mut expected = [0u8; 32];
        expected[..16].copy_from_slice(&frame_tag(&base, 0, SESSION_KEY_DOMAIN, &[9u8; 32]));
        expected[16..].copy_from_slice(&frame_tag(&base, 1, SESSION_KEY_DOMAIN, &[9u8; 32]));

        assert_eq!(entropy.session_key(&base), expected);
        assert_eq!(SESSION_KEY_DOMAIN, b"wf-nonce-session-v1");
    }

    /// A literal vector, so a change to `frame_tag` itself (which the
    /// structural test above would follow along with) is caught too.
    #[test]
    fn the_session_key_matches_its_pinned_vector() {
        let entropy = SessionEntropy::from_random_bytes([9u8; 32]);
        assert_eq!(entropy.session_key(&[7u8; 32]), PINNED_KEY);
    }

    #[test]
    fn different_entropy_gives_a_different_key() {
        let base = [7u8; 32];
        let a = SessionEntropy::from_random_bytes([1u8; 32]);
        let b = SessionEntropy::from_random_bytes([2u8; 32]);
        assert_ne!(a.session_key(&base), b.session_key(&base));
    }

    /// The boot id is told to every management client, so it must not be any
    /// part of the entropy or of the key made from it.
    #[test]
    fn the_boot_id_differs_per_boot_and_is_not_the_entropy() {
        let a = SessionEntropy::from_random_bytes([1u8; 32]);
        let b = SessionEntropy::from_random_bytes([2u8; 32]);
        assert_ne!(a.boot_id(), b.boot_id());
        assert_eq!(a.boot_id(), a.boot_id());
        assert_ne!(a.boot_id().to_le_bytes(), [1u8; 4]);
    }

    #[test]
    fn a_different_node_key_gives_a_different_key() {
        let entropy = SessionEntropy::from_random_bytes([1u8; 32]);
        assert_ne!(
            entropy.session_key(&[7u8; 32]),
            entropy.session_key(&[8u8; 32])
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn two_os_draws_differ() {
        let base = [7u8; 32];
        assert_ne!(
            SessionEntropy::from_os_rng().session_key(&base),
            SessionEntropy::from_os_rng().session_key(&base)
        );
    }

    /// Computed independently of this crate, from design 51 §4.2's
    /// derivation and `frame_tag`'s definition, with Python's `hashlib`:
    ///
    /// ```text
    /// ft = lambda k, c, ctx, f: blake2s(b"wayfinder-tag-v2" + k + c.to_bytes(8, "big")
    ///                                  + len(ctx).to_bytes(4, "big") + ctx + f).digest()[:16]
    /// ft(b"\x07" * 32, 0, b"wf-nonce-session-v1", b"\x09" * 32)
    ///     + ft(b"\x07" * 32, 1, b"wf-nonce-session-v1", b"\x09" * 32)
    /// ```
    const PINNED_KEY: [u8; 32] = [
        0x9b, 0x2e, 0xc3, 0x14, 0x2c, 0xff, 0x8e, 0xf3, 0x96, 0x5c, 0xd2, 0xbf, 0x69, 0x39, 0x22,
        0x76, 0xd1, 0x4d, 0x55, 0x2a, 0x6c, 0x20, 0x28, 0xc4, 0x31, 0xad, 0xb6, 0xfc, 0x52, 0xcf,
        0x0e, 0xfd,
    ];
}
