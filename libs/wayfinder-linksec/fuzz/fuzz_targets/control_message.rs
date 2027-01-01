#![no_main]
//! The key-exchange message parser and state machine, on arbitrary bytes.

mod common;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| common::run(data, true));
