//! Fuzz [`aead::open_in_place`]: every byte of a received SecTAG'd frame —
//! AAD, ciphertext and ICV — is the sender's to choose.
//!
//! The input is split as `key(32) ‖ nonce(12) ‖ aad_len(1) ‖ icv(16) ‖ rest`,
//! with the AAD cut from the front of `rest` and the remainder the
//! ciphertext. Beyond not panicking, three properties:
//!
//! - a failed open leaves the buffer exactly as given (no plaintext of a
//!   forgery escapes);
//! - re-sealing whatever opened reproduces the same ciphertext and ICV;
//! - a freshly sealed frame opens, and flipping its first byte (of the
//!   ciphertext, or of the ICV when the ciphertext is empty) makes it
//!   `NotValid`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wayfinder_auth::aead::AeadError;
use wayfinder_auth::aead::ICV_LEN;
use wayfinder_auth::aead::open_in_place;
use wayfinder_auth::aead::seal_in_place;

fuzz_target!(|data: &[u8]| {
    if data.len() < 45 + ICV_LEN {
        return;
    }
    let key: [u8; 32] = data[..32].try_into().unwrap();
    let nonce: [u8; 12] = data[32..44].try_into().unwrap();
    let aad_len = usize::from(data[44]) % 48;
    let icv: [u8; ICV_LEN] = data[45..45 + ICV_LEN].try_into().unwrap();
    let rest = &data[45 + ICV_LEN..];
    if rest.len() < aad_len {
        return;
    }
    let (aad, ciphertext) = rest.split_at(aad_len);

    let mut buf = ciphertext.to_vec();
    match open_in_place(&key, &nonce, aad, &mut buf, &icv) {
        Ok(()) => {
            let again = seal_in_place(&key, &nonce, aad, &mut buf).unwrap();
            assert_eq!(buf, ciphertext);
            assert_eq!(again, icv);
        }
        Err(_) => assert_eq!(buf, ciphertext, "a failed open must not decrypt"),
    }

    // Seal the same bytes as plaintext, check the frame opens and that one
    // flipped bit fails it.
    let mut sealed = ciphertext.to_vec();
    let mut tag = seal_in_place(&key, &nonce, aad, &mut sealed).unwrap();
    let mut opened = sealed.clone();
    open_in_place(&key, &nonce, aad, &mut opened, &tag).unwrap();
    assert_eq!(opened, ciphertext);

    let mut bad = sealed.clone();
    if let Some(b) = bad.first_mut() {
        *b ^= 1;
    } else {
        tag[0] ^= 1;
    }
    assert_eq!(
        open_in_place(&key, &nonce, aad, &mut bad, &tag),
        Err(AeadError::NotValid)
    );
});
