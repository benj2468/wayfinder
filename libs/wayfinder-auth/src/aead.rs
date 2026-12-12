//! ChaCha20-Poly1305 (RFC 8439 §2.8) for design 27's link-layer encryption
//! (`docs/design/27-link-layer-encryption.md` §2.1, §4.2).
//!
//! This is the AEAD the SecY seals each frame with: RustCrypto's
//! `chacha20poly1305`, used through its detached in-place API, with the RFC's
//! 16-byte tag as the frame's ICV. Nothing here is our own construction. The
//! module is a thin, fixed-shape front on that crate, so the link layer names
//! one key, one nonce and one ICV size, and gets distinct errors for a frame
//! that is too long and a frame that does not verify.
//!
//! **The ICV is always 16 bytes**, and the type says so (`[u8; ICV_LEN]`): a
//! truncated tag cannot be passed in, so there is no length to refuse at run
//! time. Design 27 §10.2 measured that an 8-byte ICV (SecTAG version 1)
//! rescues no frame on any carrier, so it was dropped from this module.
//!
//! **What a forger faces.** RFC 8439 §4 bounds a Poly1305 forgery at
//! `8⌈L/16⌉ / 2^106` per attempt, where `L` is the MAC input in bytes (AAD and
//! ciphertext, each padded to 16, plus the 16-byte length block). For a 512 B
//! frame (34 blocks) that is about `2^-97.9`.
//!
//! **Fail closed, and nothing in the clear on failure.** [`open_in_place`]
//! checks the ICV first, compares it in constant time, and decrypts only if it
//! matched (`chacha20poly1305`'s `decrypt_inout_detached` does both): a frame
//! that fails leaves the buffer holding the ciphertext it was given, so no
//! caller can act on a forgery's plaintext by mistake. A test pins that
//! behaviour, so a change in the crate would show here.
//!
//! Heap-free and `no_std`: the same code runs on the WL55. Behind the `aead`
//! feature, so a board that never secures a link links none of it.

use chacha20poly1305::AeadInOut;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::KeyInit;

/// The AEAD key length in bytes (ChaCha20's 256-bit key).
pub const AEAD_KEY_LEN: usize = 32;

/// The nonce length in bytes (RFC 8439's 96-bit nonce). Design 27 builds it as
/// `0x00000000 ‖ PN`; a nonce must never repeat under one key.
pub const AEAD_NONCE_LEN: usize = 12;

/// The ICV length in bytes: Poly1305's full tag (SecTAG version 0).
pub const ICV_LEN: usize = 16;

/// Why [`seal_in_place`] or [`open_in_place`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// The message is longer than one nonce's keystream (RFC 8439 caps it
    /// at 2^38 − 64 bytes). Unreachable for a frame; checked so it is a
    /// refusal rather than a panic in the cipher.
    TooLong,
    /// The ICV did not match: the frame was forged, corrupted, or sealed under
    /// another key, nonce or AAD. The buffer is left as it was given.
    NotValid,
}

/// Encrypt `buf` in place and return its ICV.
///
/// `aad` is authenticated but neither encrypted nor copied. On error `buf` is
/// untouched.
///
/// # Errors
///
/// [`AeadError::TooLong`] if `buf` exceeds one nonce's keystream.
pub fn seal_in_place(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; ICV_LEN], AeadError> {
    if !fits_keystream(buf.len()) {
        return Err(AeadError::TooLong);
    }
    ChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(nonce.into(), aad, buf.into())
        .map(Into::into)
        // The crate's only refusal is the length checked above.
        .map_err(|_| AeadError::TooLong)
}

/// Verify `icv` over `aad` and the ciphertext in `buf`, then decrypt `buf` in
/// place.
///
/// The ICV is checked first, in constant time, and `buf` is decrypted only if
/// it matched; on any error `buf` still holds the ciphertext.
///
/// # Errors
///
/// [`AeadError::TooLong`] if `buf` exceeds one nonce's keystream;
/// [`AeadError::NotValid`] if the ICV does not match.
pub fn open_in_place(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    icv: &[u8; ICV_LEN],
) -> Result<(), AeadError> {
    if !fits_keystream(buf.len()) {
        return Err(AeadError::TooLong);
    }
    ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(nonce.into(), aad, buf.into(), icv.into())
        .map_err(|_| AeadError::NotValid)
}

/// Whether a `len`-byte message fits one nonce's keystream: ChaCha20's 32-bit
/// block counter starts at 1 for the message (block 0 is the Poly1305 key).
/// This is `chacha20poly1305`'s own bound (`len / 64 < 2^32 − 1`), checked
/// here first so an over-long frame is [`AeadError::TooLong`] on both sides
/// rather than the crate's single opaque error.
fn fits_keystream(len: usize) -> bool {
    // `u64` so the bound is exact on a 32-bit target, where it can never be
    // exceeded, and on a 64-bit one, where it can.
    (len as u64) / 64 < u64::from(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8439 §2.8.2: the AEAD test vector.
    const RFC_282_KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    /// The 32-bit fixed-common part `07 00 00 00` followed by the IV
    /// `40 .. 47`.
    const RFC_282_NONCE: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    const RFC_282_AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    const RFC_282_PLAINTEXT: &[u8; 114] = b"Ladies and Gentlemen of the class of '99: \
If I could offer you only one tip for the future, sunscreen would be it.";
    const RFC_282_TAG: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];
    const RFC_282_CIPHERTEXT: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    const RFC_A5_KEY: [u8; 32] = [
        0x1c, 0x92, 0x40, 0xa5, 0xeb, 0x55, 0xd3, 0x8a, 0xf3, 0x33, 0x88, 0x86, 0x04, 0xf6, 0xb5,
        0xf0, 0x47, 0x39, 0x17, 0xc1, 0x40, 0x2b, 0x80, 0x09, 0x9d, 0xca, 0x5c, 0xbc, 0x20, 0x70,
        0x75, 0xc0,
    ];
    const RFC_A5_CIPHERTEXT: [u8; 265] = [
        0x64, 0xa0, 0x86, 0x15, 0x75, 0x86, 0x1a, 0xf4, 0x60, 0xf0, 0x62, 0xc7, 0x9b, 0xe6, 0x43,
        0xbd, 0x5e, 0x80, 0x5c, 0xfd, 0x34, 0x5c, 0xf3, 0x89, 0xf1, 0x08, 0x67, 0x0a, 0xc7, 0x6c,
        0x8c, 0xb2, 0x4c, 0x6c, 0xfc, 0x18, 0x75, 0x5d, 0x43, 0xee, 0xa0, 0x9e, 0xe9, 0x4e, 0x38,
        0x2d, 0x26, 0xb0, 0xbd, 0xb7, 0xb7, 0x3c, 0x32, 0x1b, 0x01, 0x00, 0xd4, 0xf0, 0x3b, 0x7f,
        0x35, 0x58, 0x94, 0xcf, 0x33, 0x2f, 0x83, 0x0e, 0x71, 0x0b, 0x97, 0xce, 0x98, 0xc8, 0xa8,
        0x4a, 0xbd, 0x0b, 0x94, 0x81, 0x14, 0xad, 0x17, 0x6e, 0x00, 0x8d, 0x33, 0xbd, 0x60, 0xf9,
        0x82, 0xb1, 0xff, 0x37, 0xc8, 0x55, 0x97, 0x97, 0xa0, 0x6e, 0xf4, 0xf0, 0xef, 0x61, 0xc1,
        0x86, 0x32, 0x4e, 0x2b, 0x35, 0x06, 0x38, 0x36, 0x06, 0x90, 0x7b, 0x6a, 0x7c, 0x02, 0xb0,
        0xf9, 0xf6, 0x15, 0x7b, 0x53, 0xc8, 0x67, 0xe4, 0xb9, 0x16, 0x6c, 0x76, 0x7b, 0x80, 0x4d,
        0x46, 0xa5, 0x9b, 0x52, 0x16, 0xcd, 0xe7, 0xa4, 0xe9, 0x90, 0x40, 0xc5, 0xa4, 0x04, 0x33,
        0x22, 0x5e, 0xe2, 0x82, 0xa1, 0xb0, 0xa0, 0x6c, 0x52, 0x3e, 0xaf, 0x45, 0x34, 0xd7, 0xf8,
        0x3f, 0xa1, 0x15, 0x5b, 0x00, 0x47, 0x71, 0x8c, 0xbc, 0x54, 0x6a, 0x0d, 0x07, 0x2b, 0x04,
        0xb3, 0x56, 0x4e, 0xea, 0x1b, 0x42, 0x22, 0x73, 0xf5, 0x48, 0x27, 0x1a, 0x0b, 0xb2, 0x31,
        0x60, 0x53, 0xfa, 0x76, 0x99, 0x19, 0x55, 0xeb, 0xd6, 0x31, 0x59, 0x43, 0x4e, 0xce, 0xbb,
        0x4e, 0x46, 0x6d, 0xae, 0x5a, 0x10, 0x73, 0xa6, 0x72, 0x76, 0x27, 0x09, 0x7a, 0x10, 0x49,
        0xe6, 0x17, 0xd9, 0x1d, 0x36, 0x10, 0x94, 0xfa, 0x68, 0xf0, 0xff, 0x77, 0x98, 0x71, 0x30,
        0x30, 0x5b, 0xea, 0xba, 0x2e, 0xda, 0x04, 0xdf, 0x99, 0x7b, 0x71, 0x4d, 0x6c, 0x6f, 0x2c,
        0x29, 0xa6, 0xad, 0x5c, 0xb4, 0x02, 0x2b, 0x02, 0x70, 0x9b,
    ];
    const RFC_A5_PLAINTEXT: [u8; 265] = [
        0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x65, 0x74, 0x2d, 0x44, 0x72, 0x61, 0x66, 0x74, 0x73,
        0x20, 0x61, 0x72, 0x65, 0x20, 0x64, 0x72, 0x61, 0x66, 0x74, 0x20, 0x64, 0x6f, 0x63, 0x75,
        0x6d, 0x65, 0x6e, 0x74, 0x73, 0x20, 0x76, 0x61, 0x6c, 0x69, 0x64, 0x20, 0x66, 0x6f, 0x72,
        0x20, 0x61, 0x20, 0x6d, 0x61, 0x78, 0x69, 0x6d, 0x75, 0x6d, 0x20, 0x6f, 0x66, 0x20, 0x73,
        0x69, 0x78, 0x20, 0x6d, 0x6f, 0x6e, 0x74, 0x68, 0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x6d,
        0x61, 0x79, 0x20, 0x62, 0x65, 0x20, 0x75, 0x70, 0x64, 0x61, 0x74, 0x65, 0x64, 0x2c, 0x20,
        0x72, 0x65, 0x70, 0x6c, 0x61, 0x63, 0x65, 0x64, 0x2c, 0x20, 0x6f, 0x72, 0x20, 0x6f, 0x62,
        0x73, 0x6f, 0x6c, 0x65, 0x74, 0x65, 0x64, 0x20, 0x62, 0x79, 0x20, 0x6f, 0x74, 0x68, 0x65,
        0x72, 0x20, 0x64, 0x6f, 0x63, 0x75, 0x6d, 0x65, 0x6e, 0x74, 0x73, 0x20, 0x61, 0x74, 0x20,
        0x61, 0x6e, 0x79, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x2e, 0x20, 0x49, 0x74, 0x20, 0x69, 0x73,
        0x20, 0x69, 0x6e, 0x61, 0x70, 0x70, 0x72, 0x6f, 0x70, 0x72, 0x69, 0x61, 0x74, 0x65, 0x20,
        0x74, 0x6f, 0x20, 0x75, 0x73, 0x65, 0x20, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x65, 0x74,
        0x2d, 0x44, 0x72, 0x61, 0x66, 0x74, 0x73, 0x20, 0x61, 0x73, 0x20, 0x72, 0x65, 0x66, 0x65,
        0x72, 0x65, 0x6e, 0x63, 0x65, 0x20, 0x6d, 0x61, 0x74, 0x65, 0x72, 0x69, 0x61, 0x6c, 0x20,
        0x6f, 0x72, 0x20, 0x74, 0x6f, 0x20, 0x63, 0x69, 0x74, 0x65, 0x20, 0x74, 0x68, 0x65, 0x6d,
        0x20, 0x6f, 0x74, 0x68, 0x65, 0x72, 0x20, 0x74, 0x68, 0x61, 0x6e, 0x20, 0x61, 0x73, 0x20,
        0x2f, 0xe2, 0x80, 0x9c, 0x77, 0x6f, 0x72, 0x6b, 0x20, 0x69, 0x6e, 0x20, 0x70, 0x72, 0x6f,
        0x67, 0x72, 0x65, 0x73, 0x73, 0x2e, 0x2f, 0xe2, 0x80, 0x9d,
    ];
    const RFC_A5_NONCE: [u8; 12] = [
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];
    const RFC_A5_AAD: [u8; 12] = [
        0xf3, 0x33, 0x88, 0x86, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x91,
    ];
    const RFC_A5_TAG: [u8; 16] = [
        0xee, 0xad, 0x9d, 0x67, 0x89, 0x0c, 0xbb, 0x22, 0x39, 0x23, 0x36, 0xfe, 0xa1, 0x85, 0x1f,
        0x38,
    ];

    /// A deterministic byte stream for the round-trip test (xorshift64), so
    /// a failure reproduces without a seed in the output.
    struct Bytes(u64);
    impl Bytes {
        fn next(&mut self) -> u8 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 24) as u8
        }
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                *b = self.next();
            }
        }
    }

    #[test]
    fn seals_rfc_8439_section_2_8_2() {
        let mut buf = *RFC_282_PLAINTEXT;
        let icv = seal_in_place(&RFC_282_KEY, &RFC_282_NONCE, &RFC_282_AAD, &mut buf).unwrap();
        assert_eq!(buf, RFC_282_CIPHERTEXT);
        assert_eq!(icv, RFC_282_TAG);
    }

    #[test]
    fn opens_rfc_8439_appendix_a_5() {
        let mut buf = RFC_A5_CIPHERTEXT;
        open_in_place(
            &RFC_A5_KEY,
            &RFC_A5_NONCE,
            &RFC_A5_AAD,
            &mut buf,
            &RFC_A5_TAG,
        )
        .unwrap();
        assert_eq!(buf, RFC_A5_PLAINTEXT);
    }

    /// Flipping any bit of the AAD, the ciphertext or the ICV fails the frame,
    /// and the buffer is left holding exactly the ciphertext it was given.
    #[test]
    fn any_flipped_bit_is_not_valid_and_leaves_the_ciphertext() {
        for i in 0..RFC_A5_AAD.len() + RFC_A5_CIPHERTEXT.len() + ICV_LEN {
            for bit in [0x01u8, 0x80] {
                let mut aad = RFC_A5_AAD;
                let mut ct = RFC_A5_CIPHERTEXT;
                let mut icv = RFC_A5_TAG;
                if i < aad.len() {
                    aad[i] ^= bit;
                } else if i < aad.len() + ct.len() {
                    ct[i - aad.len()] ^= bit;
                } else {
                    icv[i - aad.len() - ct.len()] ^= bit;
                }
                let given = ct;
                let got = open_in_place(&RFC_A5_KEY, &RFC_A5_NONCE, &aad, &mut ct, &icv);
                assert_eq!(got, Err(AeadError::NotValid), "byte {i}, bit {bit:#x}");
                assert_eq!(ct, given, "a failed open must not decrypt");
            }
        }
        let mut ct = RFC_A5_CIPHERTEXT;
        assert!(
            open_in_place(
                &RFC_A5_KEY,
                &RFC_A5_NONCE,
                &RFC_A5_AAD,
                &mut ct,
                &RFC_A5_TAG
            )
            .is_ok()
        );
    }

    #[test]
    fn another_key_or_nonce_is_not_valid() {
        let mut key = RFC_A5_KEY;
        key[31] ^= 1;
        let mut ct = RFC_A5_CIPHERTEXT;
        assert_eq!(
            open_in_place(&key, &RFC_A5_NONCE, &RFC_A5_AAD, &mut ct, &RFC_A5_TAG),
            Err(AeadError::NotValid)
        );
        let mut nonce = RFC_A5_NONCE;
        nonce[0] ^= 1;
        assert_eq!(
            open_in_place(&RFC_A5_KEY, &nonce, &RFC_A5_AAD, &mut ct, &RFC_A5_TAG),
            Err(AeadError::NotValid)
        );
        assert_eq!(ct, RFC_A5_CIPHERTEXT);
    }

    /// An empty message and an empty AAD are both valid (integrity-only mode
    /// seals an empty plaintext under a long AAD), and the AAD's length is
    /// authenticated.
    #[test]
    fn empty_message_and_aad_round_trip() {
        let mut icv = seal_in_place(&RFC_282_KEY, &RFC_282_NONCE, &[], &mut []).unwrap();
        open_in_place(&RFC_282_KEY, &RFC_282_NONCE, &[], &mut [], &icv).unwrap();
        icv[0] ^= 1;
        assert_eq!(
            open_in_place(&RFC_282_KEY, &RFC_282_NONCE, &[], &mut [], &icv),
            Err(AeadError::NotValid)
        );

        let icv = seal_in_place(&RFC_282_KEY, &RFC_282_NONCE, &RFC_282_AAD, &mut []).unwrap();
        assert_eq!(
            open_in_place(
                &RFC_282_KEY,
                &RFC_282_NONCE,
                &RFC_282_AAD[..11],
                &mut [],
                &icv
            ),
            Err(AeadError::NotValid),
            "the AAD's length is authenticated"
        );
    }

    /// Every message length to 600 B (past every carrier's reassembly cap),
    /// with AAD lengths spanning the 16-byte padding boundary, seals and opens
    /// back to the plaintext, and the ciphertext is not the plaintext.
    #[test]
    fn round_trips_every_frame_length() {
        let mut rng = Bytes(0x9e37_79b9_7f4a_7c15);
        for msg_len in 0..=600usize {
            let aad_len = msg_len % 41;
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            let mut aad = [0u8; 40];
            let mut msg = [0u8; 600];
            rng.fill(&mut key);
            rng.fill(&mut nonce);
            rng.fill(&mut aad[..aad_len]);
            rng.fill(&mut msg[..msg_len]);
            let aad = &aad[..aad_len];
            let msg = &msg[..msg_len];

            let mut buf = [0u8; 600];
            buf[..msg_len].copy_from_slice(msg);
            let icv = seal_in_place(&key, &nonce, aad, &mut buf[..msg_len]).unwrap();
            if msg_len >= 16 {
                assert_ne!(&buf[..msg_len], msg, "{msg_len} B left in the clear");
            }
            open_in_place(&key, &nonce, aad, &mut buf[..msg_len], &icv).unwrap();
            assert_eq!(&buf[..msg_len], msg, "{msg_len} B");
        }
    }

    #[test]
    fn the_keystream_bound_is_the_32_bit_counter_from_block_one() {
        assert!(fits_keystream(0));
        assert!(fits_keystream(512));
        assert!(fits_keystream(u32::MAX as usize));
        #[cfg(target_pointer_width = "64")]
        {
            let blocks = u32::MAX as usize;
            assert!(fits_keystream(blocks * 64 - 1));
            assert!(!fits_keystream(blocks * 64));
            assert!(!fits_keystream(usize::MAX));
        }
    }
}
