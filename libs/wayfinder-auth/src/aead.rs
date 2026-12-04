//! ChaCha20-Poly1305 (RFC 8439 §2.8) with a 16- or 8-byte ICV, for design 27's
//! link-layer encryption (`docs/design/27-link-layer-encryption.md` §2.1, §4.2).
//!
//! This is the AEAD the SecY seals each frame with. It is RFC 8439's
//! construction, assembled from RustCrypto's `chacha20` and `poly1305` rather
//! than taken from `chacha20poly1305`, for one reason: that crate fixes the tag
//! at 16 bytes, and design 27's SecTAG version 1 carries an **8-byte ICV**:
//!
//! - **Version 0** ([`IcvLen::Full`]): the RFC's 16-byte tag, unchanged.
//! - **Version 1** ([`IcvLen::Short`]): the **first 8 bytes** of that same tag.
//!   Nothing else differs: the same one-time Poly1305 key, the same MAC input
//!   (with the AAD and ciphertext lengths), the same keystream. Truncation is
//!   the only step without an RFC behind it, so it is pinned twice in the
//!   tests: to the RFC's own vectors, and to `chacha20poly1305`'s full tag on
//!   random inputs.
//!
//! **What an 8-byte ICV costs a forger.** Two figures, and only the second is
//! proven:
//!
//! - **2^-64 per attempt** is the blind-guess floor: no attempt does better
//!   than guessing 64 bits.
//! - **`⌈L/16⌉ × 2^-39` per attempt** is the ceiling Poly1305's own proof
//!   gives, where `L` is the MAC input in bytes (AAD and ciphertext, each
//!   padded to 16, plus the 16-byte length block). Bernstein bounds the chance
//!   that two distinct messages' tags differ by any one chosen 128-bit value at
//!   `8⌈L/16⌉ / 2^106`. An 8-byte ICV is the tag's low 64 bits, so a forgery
//!   lands if the difference is any of 2^64 values, and the union bound
//!   multiplies by 2^64. For a 270 B frame (BLE's cap, 18 blocks) that is about
//!   2^-34.8; for a 512 B frame (34 blocks), about 2^-33.9.
//!
//! No known attack reaches the ceiling, so the true figure may be near the
//! floor, but the ceiling is the number to design to. It is why version 1 is
//! offered only on links configured for it (design 27 §4.6), and why §4.2
//! limits it to carriers whose airtime bounds the attempt rate. The 8 bytes it
//! saves decide BLE's fit (§4.2's table).
//!
//! **Fail closed, and nothing in the clear on failure.** [`open_in_place`]
//! checks the ICV first, compares it in constant time, and decrypts only if
//! it matched: a frame that fails leaves the buffer holding the ciphertext it
//! was given, so no caller can act on a forgery's plaintext by mistake.
//!
//! Heap-free and `no_std`: the same code runs on the WL55. Behind the `aead`
//! feature, so a board that never secures a link links none of it.

use chacha20::ChaCha20;
use chacha20::cipher::KeyIvInit;
use chacha20::cipher::StreamCipher;
use chacha20::cipher::StreamCipherSeek;
use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit;
use poly1305::universal_hash::UniversalHash;
use subtle::ConstantTimeEq;

/// The AEAD key length in bytes (ChaCha20's 256-bit key).
pub const AEAD_KEY_LEN: usize = 32;

/// The nonce length in bytes (RFC 8439's 96-bit nonce). Design 27 builds it as
/// `0x00000000 ‖ PN`; a nonce must never repeat under one key.
pub const AEAD_NONCE_LEN: usize = 12;

/// The longest ICV this module produces: Poly1305's full 16-byte tag.
pub const MAX_ICV_LEN: usize = 16;

/// How many bytes of the Poly1305 tag a frame carries — design 27's SecTAG
/// version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcvLen {
    /// The full 16-byte tag: RFC 8439 exactly (SecTAG version 0).
    Full,
    /// The first 8 bytes of the tag (SecTAG version 1), for links whose
    /// fragment budget needs the 8 bytes back.
    Short,
}

impl IcvLen {
    /// The ICV's length in bytes: 16 or 8.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Full => 16,
            Self::Short => 8,
        }
    }

    /// The variant whose length is `len`, or `None` if `len` is neither 16
    /// nor 8.
    #[must_use]
    pub const fn from_bytes(len: usize) -> Option<Self> {
        match len {
            16 => Some(Self::Full),
            8 => Some(Self::Short),
            _ => None,
        }
    }
}

/// Why [`seal_in_place`] or [`open_in_place`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// The ICV slice is neither 16 nor 8 bytes long.
    IcvLength,
    /// The message is longer than one nonce's keystream (RFC 8439 caps it
    /// at 2^38 − 64 bytes). Unreachable for a frame; checked so it is a
    /// refusal rather than a panic in the cipher.
    TooLong,
    /// The ICV did not match: the frame was forged, corrupted, or sealed under
    /// another key, nonce or AAD. The buffer is left as it was given.
    NotValid,
}

/// Encrypt `buf` in place and write its ICV into `icv`.
///
/// `icv`'s length picks the [`IcvLen`]: 16 bytes for the full tag, 8 for the
/// truncated one. `aad` is authenticated but neither encrypted nor copied.
/// On error `buf` is untouched.
///
/// # Errors
///
/// [`AeadError::IcvLength`] if `icv` is not 16 or 8 bytes;
/// [`AeadError::TooLong`] if `buf` exceeds one nonce's keystream.
pub fn seal_in_place(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    icv: &mut [u8],
) -> Result<(), AeadError> {
    let len = IcvLen::from_bytes(icv.len()).ok_or(AeadError::IcvLength)?;
    if !fits_keystream(buf.len()) {
        return Err(AeadError::TooLong);
    }
    let (mut cipher, mac) = start(key, nonce);
    cipher.apply_keystream(buf);
    let tag = finish(mac, aad, buf);
    icv.copy_from_slice(&tag[..len.bytes()]);
    Ok(())
}

/// Verify `icv` over `aad` and the ciphertext in `buf`, then decrypt `buf` in
/// place.
///
/// The ICV is checked first, in constant time, and `buf` is decrypted only if
/// it matched; on any error `buf` still holds the ciphertext.
///
/// # Errors
///
/// [`AeadError::IcvLength`] if `icv` is not 16 or 8 bytes;
/// [`AeadError::TooLong`] if `buf` exceeds one nonce's keystream;
/// [`AeadError::NotValid`] if the ICV does not match.
pub fn open_in_place(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    icv: &[u8],
) -> Result<(), AeadError> {
    let len = IcvLen::from_bytes(icv.len()).ok_or(AeadError::IcvLength)?;
    if !fits_keystream(buf.len()) {
        return Err(AeadError::TooLong);
    }
    let (mut cipher, mac) = start(key, nonce);
    let tag = finish(mac, aad, buf);
    if !bool::from(tag[..len.bytes()].ct_eq(icv)) {
        return Err(AeadError::NotValid);
    }
    cipher.apply_keystream(buf);
    Ok(())
}

/// RFC 8439 §2.6 and §2.8's setup: the Poly1305 one-time key is the first 32
/// bytes of keystream block 0, and the message is enciphered from block 1.
/// Returns the cipher positioned at block 1 and the keyed MAC.
fn start(key: &[u8; AEAD_KEY_LEN], nonce: &[u8; AEAD_NONCE_LEN]) -> (ChaCha20, Poly1305) {
    let mut cipher = ChaCha20::new(key.into(), nonce.into());
    let mut otk = [0u8; 32];
    cipher.apply_keystream(&mut otk);
    let mac = Poly1305::new(&otk.into());
    cipher.seek(64u64);
    (cipher, mac)
}

/// RFC 8439 §2.8's MAC input: `aad ‖ pad16 ‖ ciphertext ‖ pad16 ‖
/// le64(aad len) ‖ le64(ciphertext len)`, returning the full 16-byte tag.
fn finish(mut mac: Poly1305, aad: &[u8], ciphertext: &[u8]) -> [u8; MAX_ICV_LEN] {
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update_padded(&lens);
    mac.finalize().into()
}

/// Whether a `len`-byte message fits one nonce's keystream: ChaCha20's 32-bit
/// block counter starts at 1 for the message (block 0 is the Poly1305 key), so
/// at most `(2^32 − 1) × 64` bytes.
fn fits_keystream(len: usize) -> bool {
    // `u64` so the bound is exact on a 32-bit target, where it can never be
    // exceeded, and on a 64-bit one, where it can.
    (len as u64) <= u64::from(u32::MAX) * 64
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

    /// A deterministic byte stream for the cross-check tests (xorshift64), so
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
    fn full_icv_seals_rfc_8439_section_2_8_2() {
        let mut buf = *RFC_282_PLAINTEXT;
        let mut icv = [0u8; 16];
        seal_in_place(
            &RFC_282_KEY,
            &RFC_282_NONCE,
            &RFC_282_AAD,
            &mut buf,
            &mut icv,
        )
        .unwrap();
        assert_eq!(buf, RFC_282_CIPHERTEXT);
        assert_eq!(icv, RFC_282_TAG);
    }

    /// Version 1's ICV is the first 8 bytes of the RFC tag, and the ciphertext
    /// is the RFC's: truncation changes nothing else.
    #[test]
    fn short_icv_is_the_first_eight_bytes_of_the_rfc_tag() {
        let mut buf = *RFC_282_PLAINTEXT;
        let mut icv = [0u8; 8];
        seal_in_place(
            &RFC_282_KEY,
            &RFC_282_NONCE,
            &RFC_282_AAD,
            &mut buf,
            &mut icv,
        )
        .unwrap();
        assert_eq!(buf, RFC_282_CIPHERTEXT);
        assert_eq!(icv, RFC_282_TAG[..8]);
    }

    #[test]
    fn full_icv_opens_rfc_8439_appendix_a_5() {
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

    #[test]
    fn short_icv_opens_rfc_8439_appendix_a_5() {
        let mut buf = RFC_A5_CIPHERTEXT;
        open_in_place(
            &RFC_A5_KEY,
            &RFC_A5_NONCE,
            &RFC_A5_AAD,
            &mut buf,
            &RFC_A5_TAG[..8],
        )
        .unwrap();
        assert_eq!(buf, RFC_A5_PLAINTEXT);
    }

    /// Flipping any bit of the AAD, the ciphertext or the ICV fails the frame,
    /// and the buffer is left holding exactly the ciphertext it was given.
    #[test]
    fn any_flipped_bit_is_not_valid_and_leaves_the_ciphertext() {
        for len in [16usize, 8] {
            let icv = &RFC_A5_TAG[..len];
            for i in 0..RFC_A5_AAD.len() + RFC_A5_CIPHERTEXT.len() + len {
                for bit in [0x01u8, 0x80] {
                    let mut aad = RFC_A5_AAD;
                    let mut ct = RFC_A5_CIPHERTEXT;
                    let mut icv = [0u8; 16];
                    icv[..len].copy_from_slice(&RFC_A5_TAG[..len]);
                    if i < aad.len() {
                        aad[i] ^= bit;
                    } else if i < aad.len() + ct.len() {
                        ct[i - aad.len()] ^= bit;
                    } else {
                        icv[i - aad.len() - ct.len()] ^= bit;
                    }
                    let given = ct;
                    let got = open_in_place(&RFC_A5_KEY, &RFC_A5_NONCE, &aad, &mut ct, &icv[..len]);
                    assert_eq!(
                        got,
                        Err(AeadError::NotValid),
                        "icv {len} B, byte {i}, bit {bit:#x}"
                    );
                    assert_eq!(ct, given, "a failed open must not decrypt");
                }
            }
            let mut ct = RFC_A5_CIPHERTEXT;
            assert!(open_in_place(&RFC_A5_KEY, &RFC_A5_NONCE, &RFC_A5_AAD, &mut ct, icv).is_ok());
        }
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

    /// Only 16 and 8 are ICV lengths. Anything else is refused before any work,
    /// on both sides, and leaves the buffer untouched — an empty ICV in
    /// particular must not "verify" by comparing zero bytes.
    #[test]
    fn other_icv_lengths_are_refused() {
        for len in [0usize, 1, 4, 7, 9, 12, 15, 17, 32] {
            let mut icv = [0u8; 32];
            let mut buf = *RFC_282_PLAINTEXT;
            assert_eq!(
                seal_in_place(
                    &RFC_282_KEY,
                    &RFC_282_NONCE,
                    &RFC_282_AAD,
                    &mut buf,
                    &mut icv[..len]
                ),
                Err(AeadError::IcvLength),
                "seal, {len} B"
            );
            assert_eq!(&buf, RFC_282_PLAINTEXT);
            assert_eq!(icv, [0u8; 32]);
            let mut ct = RFC_A5_CIPHERTEXT;
            assert_eq!(
                open_in_place(
                    &RFC_A5_KEY,
                    &RFC_A5_NONCE,
                    &RFC_A5_AAD,
                    &mut ct,
                    &icv[..len]
                ),
                Err(AeadError::IcvLength),
                "open, {len} B"
            );
            assert_eq!(ct, RFC_A5_CIPHERTEXT);
        }
        assert_eq!(IcvLen::from_bytes(16), Some(IcvLen::Full));
        assert_eq!(IcvLen::from_bytes(8), Some(IcvLen::Short));
        assert_eq!(IcvLen::from_bytes(12), None);
        assert_eq!(IcvLen::Full.bytes(), MAX_ICV_LEN);
        assert_eq!(IcvLen::Short.bytes(), 8);
    }

    /// An empty message and an empty AAD are both valid (integrity-only mode
    /// seals an empty plaintext under a long AAD).
    #[test]
    fn empty_message_and_aad_round_trip() {
        for len in [16usize, 8] {
            let mut icv = [0u8; 16];
            seal_in_place(&RFC_282_KEY, &RFC_282_NONCE, &[], &mut [], &mut icv[..len]).unwrap();
            open_in_place(&RFC_282_KEY, &RFC_282_NONCE, &[], &mut [], &icv[..len]).unwrap();
            icv[0] ^= 1;
            assert_eq!(
                open_in_place(&RFC_282_KEY, &RFC_282_NONCE, &[], &mut [], &icv[..len]),
                Err(AeadError::NotValid)
            );

            let mut icv = [0u8; 16];
            seal_in_place(
                &RFC_282_KEY,
                &RFC_282_NONCE,
                &RFC_282_AAD,
                &mut [],
                &mut icv[..len],
            )
            .unwrap();
            assert_eq!(
                open_in_place(
                    &RFC_282_KEY,
                    &RFC_282_NONCE,
                    &RFC_282_AAD[..11],
                    &mut [],
                    &icv[..len]
                ),
                Err(AeadError::NotValid),
                "the AAD's length is authenticated"
            );
        }
    }

    /// The full ICV and ciphertext agree with RustCrypto's `chacha20poly1305`,
    /// an independent assembly of the same RFC, over every message length to
    /// 600 B (past every carrier's reassembly cap) and AAD lengths spanning
    /// the 16-byte padding boundary; the short ICV is that tag's first 8
    /// bytes, and each opens again.
    #[test]
    fn agrees_with_chacha20poly1305_on_random_inputs() {
        use chacha20poly1305::ChaCha20Poly1305;
        use chacha20poly1305::aead::AeadInOut;
        use chacha20poly1305::aead::KeyInit as _;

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

            let reference = ChaCha20Poly1305::new(&key.into());
            let mut want = [0u8; 600];
            want[..msg_len].copy_from_slice(msg);
            let want_tag = reference
                .encrypt_inout_detached(&nonce.into(), aad, (&mut want[..msg_len]).into())
                .unwrap();

            for len in [16usize, 8] {
                let mut buf = [0u8; 600];
                buf[..msg_len].copy_from_slice(msg);
                let mut icv = [0u8; 16];
                seal_in_place(&key, &nonce, aad, &mut buf[..msg_len], &mut icv[..len]).unwrap();
                assert_eq!(buf[..msg_len], want[..msg_len], "ciphertext, {msg_len} B");
                assert_eq!(icv[..len], want_tag[..len], "icv {len}, {msg_len} B");
                open_in_place(&key, &nonce, aad, &mut buf[..msg_len], &icv[..len]).unwrap();
                assert_eq!(&buf[..msg_len], msg);
            }
        }
    }

    /// A full ICV's first 8 bytes open under the short length. That is the
    /// construction, not a flaw in it: design 27 puts the SecTAG version —
    /// which names the ICV length — in the AAD, so a frame cut from version 0
    /// to version 1 fails on the version byte rather than here.
    #[test]
    fn a_full_icv_truncated_opens_as_short() {
        let mut ct = RFC_A5_CIPHERTEXT;
        open_in_place(
            &RFC_A5_KEY,
            &RFC_A5_NONCE,
            &RFC_A5_AAD,
            &mut ct,
            &RFC_A5_TAG[..8],
        )
        .unwrap();
    }

    #[test]
    fn the_keystream_bound_is_the_32_bit_counter_from_block_one() {
        assert!(fits_keystream(0));
        assert!(fits_keystream(512));
        assert!(fits_keystream(u32::MAX as usize));
        #[cfg(target_pointer_width = "64")]
        {
            let max = (u32::MAX as usize) * 64;
            assert!(fits_keystream(max));
            assert!(!fits_keystream(max + 1));
            assert!(!fits_keystream(usize::MAX));
        }
    }
}
