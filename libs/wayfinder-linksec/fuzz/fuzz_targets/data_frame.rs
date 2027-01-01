#![no_main]
//! The data-frame validator, on arbitrary bytes from a neighbour.

mod common;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| common::run(data, false));
