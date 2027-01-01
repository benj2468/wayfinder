//! Node key material: an Ed25519 identity keypair plus the X25519 key used for
//! pairwise key agreement, both derived deterministically from one 32-byte seed.

use blake2::Blake2s256;
use blake2::Digest;
use ed25519_dalek::Signature;
use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey;
use ed25519_dalek::VerifyingKey;
use x25519_dalek::PublicKey;
use x25519_dalek::StaticSecret;

use crate::AuthError;

/// Domain-separation label folded into the seed when deriving the X25519 secret,
/// so the agreement key is independent of the Ed25519 signing key even though
/// both come from the same seed.
const X25519_DERIVE_LABEL: &[u8] = b"wayfinder-x25519-v1";

/// Label folded into the seed when deriving WireGuard's X25519 secret (design 70
/// §6), so WireGuard never shares a key with the certificate or design 27.
const WG_X25519_DERIVE_LABEL: &[u8] = b"wayfinder-wg-x25519-v1";

/// Domain prefix of a key binding (design 75 §4.1). No other message a node key
/// signs starts with it, so no other signature can be read as a binding.
pub const KEY_BINDING_LABEL: &[u8] = b"wayfinder-key-binding-v1";

/// Length of the message a key binding signs: the label, then both keys.
const KEY_BINDING_MSG_LEN: usize = KEY_BINDING_LABEL.len() + 64;

/// `label || ed || x`, on the stack.
fn key_binding_msg(ed_pubkey: &[u8; 32], x_pubkey: &[u8; 32]) -> [u8; KEY_BINDING_MSG_LEN] {
    let mut msg = [0u8; KEY_BINDING_MSG_LEN];
    let (label, keys) = msg.split_at_mut(KEY_BINDING_LABEL.len());
    label.copy_from_slice(KEY_BINDING_LABEL);
    keys[..32].copy_from_slice(ed_pubkey);
    keys[32..].copy_from_slice(x_pubkey);
    msg
}

/// A node's long-term key material.
///
/// Holds the Ed25519 signing key (its cryptographic identity, bound to a MAC by
/// a [`MembershipCert`](crate::MembershipCert)) and a matching X25519 secret for
/// deriving pairwise data-plane keys with neighbors.  Both are derived from a
/// single 32-byte seed via [`Keypair::from_seed`], so persisting a node's
/// identity is just persisting that seed.
pub struct Keypair {
    signing: SigningKey,
    x_secret: StaticSecret,
}

impl Keypair {
    /// Length of a node's identity seed — the 32 bytes an Ed25519 signing key
    /// is built from, and from which the X25519 secret is derived.
    ///
    /// Named here because the seed *is* the identity: anything that persists,
    /// transports or validates one (an embedded node's durable record, the
    /// CLI's "is this file a seed or a certificate?" length check) is asking
    /// about this type, not about a bare 32.
    pub const SEED_LEN: usize = 32;

    /// Derive a keypair deterministically from a 32-byte seed.  The same seed
    /// always yields the same identity, so a node persists its identity by
    /// persisting the seed.  The X25519 secret is derived from a domain-separated
    /// hash of the seed so it is independent of the Ed25519 key.
    pub fn from_seed(seed: &[u8; Self::SEED_LEN]) -> Self {
        let signing = SigningKey::from_bytes(seed);

        let mut h = Blake2s256::new();
        h.update(X25519_DERIVE_LABEL);
        h.update(seed);
        let x_seed: [u8; 32] = h.finalize().into();

        Self {
            signing,
            x_secret: StaticSecret::from(x_seed),
        }
    }

    /// Generate a fresh random keypair from OS entropy.  Host-only (the portal
    /// and `wayfinder-tap` enrollment); embedded nodes load a persisted seed.
    #[cfg(feature = "std")]
    pub fn generate() -> Self {
        Self::from_seed(&Self::generate_seed())
    }

    /// Generate a fresh random 32-byte identity seed from OS entropy, for a node
    /// persisting a new identity on first boot.  The returned seed *is* the
    /// identity — store it securely.  Host-only; embedded nodes load a persisted
    /// seed rather than generate one.
    #[cfg(feature = "std")]
    #[expect(
        clippy::expect_used,
        reason = "host-only keygen with no sane fallback if the OS RNG is broken; the caller (enrollment tooling) has no way to proceed without entropy anyway"
    )]
    pub fn generate_seed() -> [u8; Self::SEED_LEN] {
        let mut seed = [0u8; Self::SEED_LEN];
        getrandom::getrandom(&mut seed).expect("OS RNG unavailable");
        seed
    }

    /// This node's Ed25519 public key — the value bound to its MAC by a
    /// membership cert and used to verify its OGM signatures.
    pub fn ed_pubkey(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// This node's X25519 public key — carried in its cert so neighbors can
    /// derive the shared pairwise key with [`Keypair::pairwise_key`].
    pub fn x_pubkey(&self) -> [u8; 32] {
        PublicKey::from(&self.x_secret).to_bytes()
    }

    /// This node's stable mesh MAC address, deterministically derived from its
    /// Ed25519 public key via [`crate::derive_mac`]. Stable across restarts as
    /// long as the seed persists — unlike a MAC an OS assigns a freshly-created
    /// TAP device — and self-consistent with the MAC a membership cert binds
    /// this identity to.
    pub fn derived_mac(&self) -> interfaces::frame::Mac {
        crate::mac::derive_mac(&self.ed_pubkey())
    }

    /// Sign `msg` (e.g. an OGM's immutable header) with the Ed25519 identity key.
    /// Verify with [`verify_signature`] against [`Keypair::ed_pubkey`].
    /// `#[inline(never)]` for the reason spelled out on [`verify_signature`]:
    /// a multi-kilobyte curve25519 frame must not be folded into a caller's
    /// coroutine poll frame.
    #[inline(never)]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// This key's statement that [`Keypair::x_pubkey`] is its key-agreement key
    /// (design 75 §4.1): an Ed25519 signature over
    /// `"wayfinder-key-binding-v1" || ed_pubkey || x_pubkey`. A certificate
    /// request carries it, so a CA certifies an X25519 key next to an Ed25519
    /// key only when that key's holder vouched for the pair. Check it with
    /// [`verify_key_binding`]. Not a secret, and it needs no freshness: a seed
    /// derives exactly one X25519 key, so the statement never changes.
    pub fn key_binding_sig(&self) -> [u8; 64] {
        self.sign(&key_binding_msg(&self.ed_pubkey(), &self.x_pubkey()))
    }

    /// WireGuard's static X25519 private key (design 70 §6):
    /// `BLAKE2s("wayfinder-wg-x25519-v1" ‖ seed)`, independent of the
    /// certificate's X25519 key and of the Ed25519 key. Derived on each call,
    /// so a board that never runs WireGuard holds no copy. Secret: never log it.
    pub fn wg_secret(&self) -> [u8; 32] {
        let mut h = Blake2s256::new();
        h.update(WG_X25519_DERIVE_LABEL);
        h.update(self.signing.to_bytes());
        h.finalize().into()
    }

    /// The public half of [`Keypair::wg_secret`], which
    /// [`Keypair::signed_wg_key`] signs.
    pub fn wg_pubkey(&self) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(self.wg_secret())).to_bytes()
    }

    /// Derive the symmetric pairwise key shared with the neighbor whose X25519
    /// public key is `peer_x_pubkey` (read from that neighbor's verified cert).
    /// Both ends compute the same key from their own secret and the other's
    /// public key — no handshake.  The raw Diffie-Hellman output is hashed
    /// (with domain separation) into the returned key, which feeds
    /// [`frame_tag`](crate::frame_tag).
    ///
    /// Fails with [`AuthError::NonContributoryKey`] when `peer_x_pubkey` is a
    /// low-order point: the shared secret is then all-zero whatever our own
    /// secret is, so the "pairwise" key would be public. That certificate's
    /// holder must not be admitted as a neighbor.
    ///
    /// `#[inline(never)]` for the reason spelled out on [`verify_signature`]:
    /// a multi-kilobyte curve25519 frame must not be folded into a caller's
    /// coroutine poll frame. This one runs once per neighbour, at the point
    /// its certificate first verifies.
    #[inline(never)]
    pub fn pairwise_key(&self, peer_x_pubkey: &[u8; 32]) -> Result<[u8; 32], AuthError> {
        let shared = self
            .x_secret
            .diffie_hellman(&PublicKey::from(*peer_x_pubkey));
        if !shared.was_contributory() {
            return Err(AuthError::NonContributoryKey);
        }
        let mut h = Blake2s256::new();
        h.update(b"wayfinder-pairwise-v1");
        h.update(shared.as_bytes());
        Ok(h.finalize().into())
    }
}

/// Verify an Ed25519 `signature` over `msg` against `ed_pubkey`.  Returns
/// `false` for a malformed public key or a signature that does not verify;
/// `true` only on a valid signature.  Used to check OGM origin signatures and
/// (via the trust anchor) certificate signatures.
/// `#[inline(never)]`, and deliberately so. curve25519-dalek's verify path
/// carries a multi-kilobyte stack frame; inlined into an `async` caller it
/// becomes part of that coroutine's *poll* frame, which an executor reserves
/// for the task's entire life rather than unwinding after the call. Under LTO
/// that turned this crate's ~5 KB into a permanent reservation in the boards'
/// main task and pushed `scripts/stack-budget.py` over its budget. A signature
/// is checked at most once per received OGM, so there is nothing to gain by
/// inlining it and a board's whole RAM margin to lose.
#[inline(never)]
pub fn verify_signature(ed_pubkey: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(ed_pubkey) else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(signature))
        .is_ok()
}

/// Whether `sig` is `ed_pubkey`'s [`Keypair::key_binding_sig`] over `x_pubkey`:
/// the holder of the Ed25519 key vouches that `x_pubkey` is its key-agreement
/// key. `false` for a malformed key or any signature that does not verify.
pub fn verify_key_binding(ed_pubkey: &[u8; 32], x_pubkey: &[u8; 32], sig: &[u8; 64]) -> bool {
    verify_signature(ed_pubkey, &key_binding_msg(ed_pubkey, x_pubkey), sig)
}

/// Refuse an X25519 public key on a low-order point, for the places a key
/// enters from outside — a CA's enrollment and renewal paths, offline issuance
/// — where there is no keypair of our own to run a real agreement with.
///
/// Any scalar can probe it: X25519 clamps every scalar to a multiple of the
/// curve's cofactor, so a low-order point maps to the identity under all of
/// them, and to a non-identity point under none. A fixed probe therefore
/// decides exactly what [`Keypair::pairwise_key`] would.
///
/// `#[inline(never)]` for [`verify_signature`]'s reason.
#[inline(never)]
pub fn validate_x25519_pubkey(x_pubkey: &[u8; 32]) -> Result<(), AuthError> {
    let probe = StaticSecret::from([1u8; 32]);
    if probe
        .diffie_hellman(&PublicKey::from(*x_pubkey))
        .was_contributory()
    {
        Ok(())
    } else {
        Err(AuthError::NonContributoryKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A seed deterministically yields the same keys every time.
    #[test]
    fn from_seed_is_deterministic() {
        let a = Keypair::from_seed(&[7u8; 32]);
        let b = Keypair::from_seed(&[7u8; 32]);
        assert_eq!(a.ed_pubkey(), b.ed_pubkey());
        assert_eq!(a.x_pubkey(), b.x_pubkey());
    }

    /// Distinct seeds yield distinct identities.
    #[test]
    fn different_seeds_differ() {
        let a = Keypair::from_seed(&[1u8; 32]);
        let b = Keypair::from_seed(&[2u8; 32]);
        assert_ne!(a.ed_pubkey(), b.ed_pubkey());
    }

    /// A signature from a key verifies under that key's public half, and a
    /// tampered message does not.
    #[test]
    fn sign_then_verify_roundtrips() {
        let kp = Keypair::from_seed(&[42u8; 32]);
        let msg = b"originator message header";
        let sig = kp.sign(msg);
        assert!(verify_signature(&kp.ed_pubkey(), msg, &sig));
        assert!(!verify_signature(
            &kp.ed_pubkey(),
            b"different bytes!!",
            &sig
        ));
    }

    /// A signature does not verify under a different node's public key.
    #[test]
    fn signature_rejected_for_wrong_key() {
        let signer = Keypair::from_seed(&[3u8; 32]);
        let other = Keypair::from_seed(&[4u8; 32]);
        let sig = signer.sign(b"hello");
        assert!(!verify_signature(&other.ed_pubkey(), b"hello", &sig));
    }

    /// Both ends of a pair derive the identical pairwise key from their own
    /// secret and the peer's public X25519 key (the no-handshake property).
    #[test]
    fn pairwise_key_agreement_is_symmetric() {
        let a = Keypair::from_seed(&[10u8; 32]);
        let b = Keypair::from_seed(&[20u8; 32]);
        let ka = a.pairwise_key(&b.x_pubkey());
        let kb = b.pairwise_key(&a.x_pubkey());
        assert_eq!(ka, kb);
    }

    /// A third party derives a different key — it cannot reconstruct the pair's
    /// shared secret without one of their private keys.
    #[test]
    fn pairwise_key_differs_for_third_party() {
        let a = Keypair::from_seed(&[10u8; 32]);
        let b = Keypair::from_seed(&[20u8; 32]);
        let eve = Keypair::from_seed(&[99u8; 32]);
        let ab = a.pairwise_key(&b.x_pubkey());
        let eve_b = eve.pairwise_key(&b.x_pubkey());
        assert_ne!(ab, eve_b);
    }

    /// Decode a hex literal into a fixed-size array, for the known-answer
    /// vectors below.
    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    /// RFC 8032 §7.1 TEST 1–3: seed, public key, message, signature.
    const RFC8032_VECTORS: [(&str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    /// The standard Ed25519 known answers, through this crate's own API.
    ///
    /// Seed expansion, signing and verification all run SHA-512, and a board
    /// builds it differently from the host (`compact-sha512`), so this is what
    /// proves the two still agree bit for bit — a board and the CA disagreeing
    /// about a signature is the worst outcome a size optimisation could have.
    /// CI runs this module both with and without that feature.
    #[test]
    fn ed25519_matches_rfc8032_known_answers() {
        for (seed, public, msg, sig) in RFC8032_VECTORS {
            let kp = Keypair::from_seed(&hex::<32>(seed));
            let msg: Vec<u8> = (0..msg.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&msg[i..i + 2], 16).unwrap())
                .collect();
            let sig = hex::<64>(sig);
            assert_eq!(kp.ed_pubkey(), hex::<32>(public), "public key for {seed}");
            assert_eq!(kp.sign(&msg), sig, "signature for {seed}");
            assert!(verify_signature(&kp.ed_pubkey(), &msg, &sig));
        }
    }

    /// Every low-order point on Curve25519, in the encodings an X25519
    /// implementation accepts: the identity and the order-2, -4 and -8
    /// points, the non-canonical values `p − 1`, `p` and `p + 1`, and the
    /// all-zero point with the ignored top bit set. Any of them, as a peer's
    /// public key, makes the shared secret all-zero whatever our secret is.
    const LOW_ORDER_POINTS: [&str; 8] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
    ];

    /// A peer key on a low-order point gives an all-zero shared secret anyone
    /// can compute, so the "pairwise" key derived from it would be public.
    /// `pairwise_key` refuses it rather than returning that key (issue #103).
    #[test]
    fn pairwise_key_refuses_every_low_order_peer_key() {
        let a = Keypair::from_seed(&[10u8; 32]);
        for point in LOW_ORDER_POINTS {
            assert_eq!(
                a.pairwise_key(&hex::<32>(point)),
                Err(crate::AuthError::NonContributoryKey),
                "low-order point {point}"
            );
        }
    }

    /// The same check as a standalone validator, for the places a key enters
    /// from outside (the CA's enrollment paths) where there is no keypair of
    /// our own to run a real agreement with.
    #[test]
    fn validate_x25519_pubkey_accepts_a_real_key_and_refuses_low_order_ones() {
        for seed in [1u8, 20, 99, 255] {
            let kp = Keypair::from_seed(&[seed; 32]);
            assert_eq!(
                validate_x25519_pubkey(&kp.x_pubkey()),
                Ok(()),
                "seed {seed}"
            );
        }
        for point in LOW_ORDER_POINTS {
            assert_eq!(
                validate_x25519_pubkey(&hex::<32>(point)),
                Err(crate::AuthError::NonContributoryKey),
                "low-order point {point}"
            );
        }
    }

    /// Design 75 §4.1's pinned vector: seed `[7; 32]`, label
    /// `wayfinder-key-binding-v1`, then `ed_pubkey`, then `x_pubkey`. A change
    /// to the label or the byte order changes these bytes, and every CA that
    /// checks the binding refuses every node signed the old way.
    #[test]
    fn key_binding_sig_matches_its_pinned_vector() {
        let kp = Keypair::from_seed(&[7u8; 32]);
        let expected = "c7713b728bedac10a76d3a452fab4762e4aad43587d73e241313f219268ea5a1\
                        b6acb4a003aceea44089dc3639593ffbcad5ec285ed6c75237f4b75e1e9a420b";
        let got: String = kp
            .key_binding_sig()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, expected);
    }

    /// A key's binding verifies for its own pair, and for nothing else: not
    /// under another Ed25519 key, not over another X25519 key, and not with
    /// one bit of the signature flipped.
    #[test]
    fn key_binding_verifies_only_its_own_pair() {
        let victim = Keypair::from_seed(&[1u8; 32]);
        let attacker = Keypair::from_seed(&[2u8; 32]);
        let sig = victim.key_binding_sig();
        assert!(verify_key_binding(
            &victim.ed_pubkey(),
            &victim.x_pubkey(),
            &sig
        ));
        // The attacker's X25519 key next to the victim's Ed25519 key: the
        // squat design 75 closes.
        assert!(!verify_key_binding(
            &victim.ed_pubkey(),
            &attacker.x_pubkey(),
            &sig
        ));
        assert!(!verify_key_binding(
            &victim.ed_pubkey(),
            &attacker.x_pubkey(),
            &attacker.key_binding_sig()
        ));
        assert!(!verify_key_binding(
            &attacker.ed_pubkey(),
            &victim.x_pubkey(),
            &sig
        ));
        let mut flipped = sig;
        flipped[10] ^= 0x01;
        assert!(!verify_key_binding(
            &victim.ed_pubkey(),
            &victim.x_pubkey(),
            &flipped
        ));
    }

    /// The binding is not a bare signature over the two keys: a signature the
    /// node made over `ed || x` for some other purpose does not verify as one.
    #[test]
    fn key_binding_is_domain_separated() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let mut bare = [0u8; 64];
        bare[..32].copy_from_slice(&kp.ed_pubkey());
        bare[32..].copy_from_slice(&kp.x_pubkey());
        assert!(!verify_key_binding(
            &kp.ed_pubkey(),
            &kp.x_pubkey(),
            &kp.sign(&bare)
        ));
    }
}
