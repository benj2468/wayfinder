//! Fuzz [`aead::open_in_place`]: every byte of a received SecTAG'd frame —
//! AAD, ciphertext and ICV — is the sender's to choose.
//!
//! The input is split as `key(32) ‖ nonce(12) ‖ aad_len(1) ‖ icv_len(1) ‖
//! rest`, with the AAD and ICV cut from the front of `rest` and the remainder
//! the ciphertext. Beyond not panicking, three properties:
//!
//! - a failed open leaves the buffer exactly as given (no plaintext of a
//!   forgery escapes);
//! - re-sealing whatever opened reproduces the same ciphertext and ICV;
//! - a freshly sealed frame opens, and flipping its first byte (of whichever
//!   of AAD, ciphertext or ICV is non-empty) makes it `NotValid`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wayfinder_auth::aead::AeadError;
use wayfinder_auth::aead::open_in_place;
use wayfinder_auth::aead::seal_in_place;

fuzz_target!(|data: &[u8]| {
    if data.len() < 46 {
        return;
    }
    let key: [u8; 32] = data[..32].try_into().unwrap();
    let nonce: [u8; 12] = data[32..44].try_into().unwrap();
    let aad_len = usize::from(data[44]) % 48;
    let icv_len = usize::from(data[45]) % 20;
    let rest = &data[46..];
    if rest.len() < aad_len + icv_len {
        return;
    }
    let (aad, rest) = rest.split_at(aad_len);
    let (icv, ciphertext) = rest.split_at(icv_len);

    let mut buf = ciphertext.to_vec();
    match open_in_place(&key, &nonce, aad, &mut buf, icv) {
        Ok(()) => {
            let mut again = [0u8; 16];
            seal_in_place(&key, &nonce, aad, &mut buf, &mut again[..icv_len]).unwrap();
            assert_eq!(buf, ciphertext);
            assert_eq!(&again[..icv_len], icv);
        }
        Err(_) => assert_eq!(buf, ciphertext, "a failed open must not decrypt"),
    }

    // Seal the same bytes as plaintext, at both ICV lengths, and check the
    // frame opens and that one flipped bit fails it.
    for len in [16usize, 8] {
        let mut sealed = ciphertext.to_vec();
        let mut tag = [0u8; 16];
        seal_in_place(&key, &nonce, aad, &mut sealed, &mut tag[..len]).unwrap();
        let mut opened = sealed.clone();
        open_in_place(&key, &nonce, aad, &mut opened, &tag[..len]).unwrap();
        assert_eq!(opened, ciphertext);

        let mut bad = sealed.clone();
        if let Some(b) = bad.first_mut() {
            *b ^= 1;
        } else {
            tag[0] ^= 1;
        }
        assert_eq!(
            open_in_place(&key, &nonce, aad, &mut bad, &tag[..len]),
            Err(AeadError::NotValid)
        );
    }
});
