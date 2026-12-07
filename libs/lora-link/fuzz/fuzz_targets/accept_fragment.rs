//! Fuzz [`lora_link::accept_fragment`], the boundary a raw LoRa PHY's
//! received packet crosses before the router sees a `LinkFrame`: the
//! `[net_id][src_id]` header, the fragment header, reassembly, and then the
//! frame parse a completed reassembly is handed to.
//!
//! The reassembler it shares with `ieee802154` is already fuzzed there, but at
//! that medium's sizes. Here it runs at this one's (`FRAG_PAYLOAD` 250, five
//! fragments to 512 B), and the offset and count bounds are exactly the arithmetic
//! that changes with them.
//!
//! **One input is a sequence of packets on a fresh reassembler**, each prefixed
//! by a length byte (`[len][packet][len][packet]…`, the last one taking
//! whatever remains). A multi-fragment message, a count that changes mid
//! message and a fifth sender evicting the first are therefore reachable from a
//! single input, and a crash reproduces from the input alone rather than from
//! whatever the run fed the table before it.
#![no_main]

use interfaces::link::LinkMetrics;
use libfuzzer_sys::fuzz_target;
use lora_link::LoraReassembler;
use lora_link::MAX_FRAME_LEN;
use lora_link::MAX_REASSEMBLED_LEN;
use lora_link::accept_fragment;
use lora_link::decode_frame;

/// This node's `net_id`. Any fixed value: a packet naming another is dropped
/// before the table, and the fuzzer finds the byte that passes.
const NET_ID: u8 = 7;

fuzz_target!(|data: &[u8]| {
    let mut reassembler = LoraReassembler::new();
    let mut out = [0u8; MAX_REASSEMBLED_LEN];
    let mut rest = data;
    while let Some((&len, tail)) = rest.split_first() {
        // The radio never hands over more than one PHY payload.
        let len = usize::from(len).min(tail.len()).min(MAX_FRAME_LEN);
        let (packet, tail) = tail.split_at(len);
        rest = tail;
        if let Some((n, _)) = accept_fragment(
            &mut reassembler,
            NET_ID,
            packet,
            LinkMetrics::default(),
            &mut out,
        ) {
            // On the real path a completed frame goes straight to this parse,
            // and a reassembly stitched from two senders sharing a `src_id`
            // must fail here, not panic.
            let _ = decode_frame(&out[..n]);
        }
    }
});
