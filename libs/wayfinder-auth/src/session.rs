//! Per-boot session entropy for the next-hop challenge nonce (design 51).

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

    const PINNED_KEY: [u8; 32] = [0u8; 32];
}
