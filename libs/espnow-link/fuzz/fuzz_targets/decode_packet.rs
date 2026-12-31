//! Fuzz [`espnow_link::decode_packet`], the first of our code a received
//! ESP-NOW payload reaches: the tag, the length bounds and the frame parse.
//!
//! The first six input bytes are the radio address the payload came from. An
//! accepted frame must be the input, unchanged, from that address.
#![no_main]

use espnow_link::MAX_PACKET_LEN;
use espnow_link::decode_packet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((src, bytes)) = data.split_first_chunk::<6>() else {
        return;
    };
    if let Ok(frame) = decode_packet(*src, bytes) {
        assert!(bytes.len() <= MAX_PACKET_LEN);
        assert_eq!(frame.src.0, *src);
        assert_eq!(&frame.payload, &bytes[16..]);
    }
});
