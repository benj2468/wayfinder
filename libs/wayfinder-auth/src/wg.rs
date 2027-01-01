//! WireGuard's own key, signed by the node (design 70 §6).
//!
//! WireGuard does not reuse the certificate's X25519 key: each node derives a
//! second one from its seed ([`Keypair::wg_secret`]) and vouches for it with its
//! Ed25519 identity. A receiver checks that signature against the certificate it
//! already verified for the sender, so a key is bound to one node, one MAC and
//! one mesh, and revoking the certificate revokes the key.
//!
//! [`WgKeyMsg`] is the two-message swap (`KeyReq`/`KeyAns`) that carries a
//! signed key end to end between two nodes. Parsing it verifies nothing; call
//! [`SignedWgKey::verify`] before using the key.

use crate::AuthError;
use crate::Keypair;
use crate::VerifiedCert;
use crate::validate_x25519_pubkey;
use crate::verify_signature;

/// Domain prefix of the message a WireGuard key's signature covers. No other
/// message the identity key signs starts with it (design 70 §6, tested in
/// `wayfinder::auth`).
pub const WG_KEY_SIG_DOMAIN: &[u8; 16] = b"wf-wg-key-sig-v1";

/// `prefix ‖ mesh_id ‖ mac ‖ ed_pubkey ‖ wg_pubkey`.
const SIGNED_MSG_LEN: usize = WG_KEY_SIG_DOMAIN.len() + 4 + 6 + 32 + 32;

/// The signed message, fixed-length with no variable field, so it has one reading.
fn signed_msg(
    mesh_id: u32,
    mac: &[u8; 6],
    ed_pubkey: &[u8; 32],
    wg_pubkey: &[u8; 32],
) -> [u8; SIGNED_MSG_LEN] {
    let mut msg = [0u8; SIGNED_MSG_LEN];
    msg[..16].copy_from_slice(WG_KEY_SIG_DOMAIN);
    msg[16..20].copy_from_slice(&mesh_id.to_be_bytes());
    msg[20..26].copy_from_slice(mac);
    msg[26..58].copy_from_slice(ed_pubkey);
    msg[58..].copy_from_slice(wg_pubkey);
    msg
}

/// A node's WireGuard public key with its identity key's signature over it.
/// Not trusted until [`SignedWgKey::verify`] accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedWgKey {
    /// The claimed WireGuard X25519 public key.
    pub wg_pubkey: [u8; 32],
    /// Ed25519 signature over `WG_KEY_SIG_DOMAIN ‖ mesh_id (BE) ‖ mac ‖ ed_pubkey ‖ wg_pubkey`.
    pub signature: [u8; 64],
}

impl SignedWgKey {
    /// Encoded length: the key, then the signature.
    pub const LEN: usize = 96;

    /// `wg_pubkey ‖ signature`.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..32].copy_from_slice(&self.wg_pubkey);
        out[32..].copy_from_slice(&self.signature);
        out
    }

    /// Split `wg_pubkey ‖ signature`. Every 96 bytes parse; none is trusted.
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        let mut wg_pubkey = [0u8; 32];
        let mut signature = [0u8; 64];
        wg_pubkey.copy_from_slice(&bytes[..32]);
        signature.copy_from_slice(&bytes[32..]);
        Self {
            wg_pubkey,
            signature,
        }
    }

    /// Check the key against `peer`, the certificate already verified for the
    /// frame's sender, in our mesh `mesh_id`. Returns the WireGuard public key.
    ///
    /// [`AuthError::BadSignature`] if the signature is not `peer`'s identity key
    /// over this key, `peer`'s MAC and `mesh_id`; [`AuthError::NonContributoryKey`]
    /// for a low-order key even when its holder signed it, since every handshake
    /// with it would share a public secret.
    pub fn verify(&self, mesh_id: u32, peer: &VerifiedCert) -> Result<[u8; 32], AuthError> {
        let msg = signed_msg(mesh_id, &peer.mac.0, &peer.ed_pubkey, &self.wg_pubkey);
        if !verify_signature(&peer.ed_pubkey, &msg, &self.signature) {
            return Err(AuthError::BadSignature);
        }
        validate_x25519_pubkey(&self.wg_pubkey)?;
        Ok(self.wg_pubkey)
    }

    /// Sign an arbitrary key as `kp`, to build keys no honest node would send.
    #[cfg(test)]
    pub(crate) fn sign_for_test(kp: &Keypair, mesh_id: u32, wg_pubkey: [u8; 32]) -> Self {
        let msg = signed_msg(mesh_id, &kp.derived_mac().0, &kp.ed_pubkey(), &wg_pubkey);
        Self {
            wg_pubkey,
            signature: kp.sign(&msg),
        }
    }
}

impl Keypair {
    /// This node's [`Keypair::wg_pubkey`], signed for mesh `mesh_id` under its
    /// derived MAC, which is the MAC its certificate binds.
    pub fn signed_wg_key(&self, mesh_id: u32) -> SignedWgKey {
        let wg_pubkey = self.wg_pubkey();
        let msg = signed_msg(
            mesh_id,
            &self.derived_mac().0,
            &self.ed_pubkey(),
            &wg_pubkey,
        );
        SignedWgKey {
            wg_pubkey,
            signature: self.sign(&msg),
        }
    }
}

/// First byte of a `KeyReq`. WireGuard's own messages start with 1 to 4.
const KEY_REQ: u8 = 0x10;
/// First byte of a `KeyAns`.
const KEY_ANS: u8 = 0x11;

/// One message of the key swap (design 70 §6): `type 0 0 0 ‖ wg_pubkey ‖ signature`.
/// Each carries its sender's own signed key, so one exchange gives both sides
/// the other's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WgKeyMsg {
    /// Asks for the receiver's key, carrying the sender's.
    Req(SignedWgKey),
    /// Answers a request, carrying the answerer's key.
    Ans(SignedWgKey),
}

impl WgKeyMsg {
    /// Encoded length: a 4-byte header and a [`SignedWgKey`].
    pub const LEN: usize = 4 + SignedWgKey::LEN;

    /// Parse a received message. [`AuthError::Malformed`] for any length but
    /// [`WgKeyMsg::LEN`], an unknown type, or nonzero header padding. Verifies
    /// nothing.
    pub fn parse(bytes: &[u8]) -> Result<Self, AuthError> {
        let Ok(bytes) = <&[u8; Self::LEN]>::try_from(bytes) else {
            return Err(AuthError::Malformed);
        };
        let (header, rest) = bytes.split_at(4);
        if header[1..] != [0, 0, 0] {
            return Err(AuthError::Malformed);
        }
        let Ok(key) = <&[u8; SignedWgKey::LEN]>::try_from(rest) else {
            return Err(AuthError::Malformed);
        };
        let key = SignedWgKey::from_bytes(key);
        match header[0] {
            KEY_REQ => Ok(Self::Req(key)),
            KEY_ANS => Ok(Self::Ans(key)),
            _ => Err(AuthError::Malformed),
        }
    }

    /// Encode for the wire.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let (kind, key) = match self {
            Self::Req(key) => (KEY_REQ, key),
            Self::Ans(key) => (KEY_ANS, key),
        };
        let mut out = [0u8; Self::LEN];
        out[0] = kind;
        out[4..].copy_from_slice(&key.to_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use blake2::Blake2s256;
    use blake2::Digest;
    use x25519_dalek::PublicKey;
    use x25519_dalek::StaticSecret;

    use super::*;
    use crate::Keypair;
    use crate::VerifiedCert;
    use crate::verify_signature;

    const MESH: u32 = 0xABCD_0001;

    /// What a receiver holds for `kp` once its certificate verified.
    fn cert_of(kp: &Keypair) -> VerifiedCert {
        VerifiedCert {
            mac: kp.derived_mac(),
            ed_pubkey: kp.ed_pubkey(),
            x_pubkey: kp.x_pubkey(),
            not_before: 0,
            not_after: u64::MAX,
            admin: false,
            viewer: false,
            user: false,
            member: true,
        }
    }

    #[test]
    fn domain_is_the_16_bytes_design_70_fixes() {
        assert_eq!(WG_KEY_SIG_DOMAIN, b"wf-wg-key-sig-v1");
        assert_eq!(WG_KEY_SIG_DOMAIN.len(), 16);
    }

    /// `BLAKE2s("wayfinder-wg-x25519-v1" ‖ seed)`, and not the certificate's key.
    #[test]
    fn wg_secret_is_its_own_derivation_of_the_seed() {
        let seed = [9u8; 32];
        let kp = Keypair::from_seed(&seed);
        let mut h = Blake2s256::new();
        h.update(b"wayfinder-wg-x25519-v1");
        h.update(seed);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(kp.wg_secret(), expected);
        let public = PublicKey::from(&StaticSecret::from(expected)).to_bytes();
        assert_eq!(kp.wg_pubkey(), public);
        assert_ne!(kp.wg_pubkey(), kp.x_pubkey());
        assert_ne!(kp.wg_pubkey(), kp.ed_pubkey());
    }

    /// The signed message is `prefix ‖ mesh_id (BE) ‖ mac ‖ ed_pubkey ‖ wg_pubkey`, 90 bytes.
    #[test]
    fn signature_covers_the_pinned_layout() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let key = kp.signed_wg_key(MESH);
        assert_eq!(key.wg_pubkey, kp.wg_pubkey());
        let mut msg = [0u8; 90];
        msg[..16].copy_from_slice(b"wf-wg-key-sig-v1");
        msg[16..20].copy_from_slice(&MESH.to_be_bytes());
        msg[20..26].copy_from_slice(&kp.derived_mac().0);
        msg[26..58].copy_from_slice(&kp.ed_pubkey());
        msg[58..].copy_from_slice(&kp.wg_pubkey());
        assert!(verify_signature(&kp.ed_pubkey(), &msg, &key.signature));
    }

    #[test]
    fn verifies_against_the_signers_certificate() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let key = kp.signed_wg_key(MESH);
        assert_eq!(key.verify(MESH, &cert_of(&kp)), Ok(kp.wg_pubkey()));
    }

    #[test]
    fn refused_for_another_mesh() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let key = kp.signed_wg_key(MESH);
        assert_eq!(
            key.verify(MESH ^ 1, &cert_of(&kp)),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn refused_for_another_mac() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let key = kp.signed_wg_key(MESH);
        let mut cert = cert_of(&kp);
        cert.mac.0[5] ^= 1;
        assert_eq!(key.verify(MESH, &cert), Err(AuthError::BadSignature));
    }

    /// Another node's certificate, so another identity and MAC.
    #[test]
    fn refused_against_another_nodes_certificate() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let other = Keypair::from_seed(&[4u8; 32]);
        let key = kp.signed_wg_key(MESH);
        assert_eq!(
            key.verify(MESH, &cert_of(&other)),
            Err(AuthError::BadSignature)
        );
    }

    /// Only the identity key differs: the MAC is the signer's own.
    #[test]
    fn refused_for_another_identity_at_the_same_mac() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let other = Keypair::from_seed(&[4u8; 32]);
        let key = kp.signed_wg_key(MESH);
        let mut cert = cert_of(&kp);
        cert.ed_pubkey = other.ed_pubkey();
        assert_eq!(key.verify(MESH, &cert), Err(AuthError::BadSignature));
    }

    /// A member cannot pass its own WireGuard key off under another's certificate,
    /// nor another's key under its own signature.
    #[test]
    fn refused_when_the_key_is_swapped() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let other = Keypair::from_seed(&[4u8; 32]);
        let mut key = kp.signed_wg_key(MESH);
        key.wg_pubkey = other.wg_pubkey();
        assert_eq!(
            key.verify(MESH, &cert_of(&kp)),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn refused_with_any_signature_bit_flipped() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let good = kp.signed_wg_key(MESH);
        for i in 0..SignedWgKey::LEN {
            let mut bytes = good.to_bytes();
            bytes[i] ^= 0x01;
            let key = SignedWgKey::from_bytes(&bytes);
            assert!(key.verify(MESH, &cert_of(&kp)).is_err(), "byte {i}");
        }
    }

    /// A key every Diffie-Hellman with is zero is refused even when its holder
    /// really signed it (issue #103's rule, for this key too).
    #[test]
    fn refused_for_a_low_order_key_its_holder_signed() {
        let kp = Keypair::from_seed(&[3u8; 32]);
        let key = SignedWgKey::sign_for_test(&kp, MESH, [0u8; 32]);
        assert_eq!(
            key.verify(MESH, &cert_of(&kp)),
            Err(AuthError::NonContributoryKey)
        );
    }

    #[test]
    fn bytes_round_trip() {
        let key = Keypair::from_seed(&[3u8; 32]).signed_wg_key(MESH);
        let bytes = key.to_bytes();
        assert_eq!(bytes.len(), 96);
        assert_eq!(&bytes[..32], &key.wg_pubkey);
        assert_eq!(&bytes[32..], &key.signature);
        assert_eq!(SignedWgKey::from_bytes(&bytes), key);
    }

    // ── KeyReq / KeyAns ──────────────────────────────────────────────────

    #[test]
    fn messages_round_trip_with_their_header() {
        let key = Keypair::from_seed(&[3u8; 32]).signed_wg_key(MESH);
        for (msg, first) in [(WgKeyMsg::Req(key), 0x10), (WgKeyMsg::Ans(key), 0x11)] {
            let bytes = msg.encode();
            assert_eq!(bytes.len(), WgKeyMsg::LEN);
            assert_eq!(WgKeyMsg::LEN, 100);
            assert_eq!(bytes[..4], [first, 0, 0, 0]);
            assert_eq!(bytes[4..], key.to_bytes());
            assert_eq!(WgKeyMsg::parse(&bytes), Ok(msg));
        }
    }

    /// WireGuard's own messages (types 1 to 4) and any other first byte are not ours.
    #[test]
    fn other_first_bytes_are_refused() {
        let key = Keypair::from_seed(&[3u8; 32]).signed_wg_key(MESH);
        let mut bytes = WgKeyMsg::Req(key).encode();
        for first in (0..=u8::MAX).filter(|b| *b != 0x10 && *b != 0x11) {
            bytes[0] = first;
            assert_eq!(
                WgKeyMsg::parse(&bytes),
                Err(AuthError::Malformed),
                "{first}"
            );
        }
    }

    #[test]
    fn nonzero_header_padding_is_refused() {
        let key = Keypair::from_seed(&[3u8; 32]).signed_wg_key(MESH);
        for i in 1..4 {
            let mut bytes = WgKeyMsg::Ans(key).encode();
            bytes[i] = 1;
            assert_eq!(WgKeyMsg::parse(&bytes), Err(AuthError::Malformed), "{i}");
        }
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let key = Keypair::from_seed(&[3u8; 32]).signed_wg_key(MESH);
        let bytes = WgKeyMsg::Req(key).encode();
        assert_eq!(WgKeyMsg::parse(&[]), Err(AuthError::Malformed));
        assert_eq!(WgKeyMsg::parse(&bytes[..99]), Err(AuthError::Malformed));
        let mut long = [0u8; 101];
        long[..100].copy_from_slice(&bytes);
        assert_eq!(WgKeyMsg::parse(&long), Err(AuthError::Malformed));
    }
}
