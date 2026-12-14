//! Fuzz [`rylr998::RylrClient`]'s receive path from the serial port up: the
//! `+RCV=` framer that reads a data field by its declared length, the
//! `rx_queue` that holds a packet arriving while a command waits for its
//! response, the base64 decode, the fragment header, reassembly, and the
//! `LinkFrame` cast of a completed frame.
//!
//! Every byte the module writes after `+RCV=<addr>,<len>,` is a peer's, from
//! anyone in radio range, and the framer has had two bugs on exactly that
//! boundary (#291, #298). So the input here is **the whole serial stream**,
//! module lines and peer data alike, not a pre-split packet: what the fuzzer
//! should find is a byte sequence that panics or overflows a buffer. Every
//! call consumes at least one byte or ends the run, so a hang is a finding
//! too, and libFuzzer reports it as a timeout.
//!
//! It drives the public API (`LinkT::recv` and one command, `ping`) rather
//! than the crate-private framer, so nothing is made `pub` for the fuzzer.
//!
//! **Input layout:** the first byte is a schedule, one bit per call for the
//! first eight calls (`1` = `ping`, which waits for `+OK` and queues any
//! `+RCV=` it reads on the way; `0` = `recv`). The rest is the stream the
//! module wrote. After the schedule the client calls `recv` until the stream
//! runs dry, which every call reports as `Io`.
//!
//! **Seed it.** A random stream almost never holds a `+RCV=` line whose data
//! is valid base64 of a valid fragment, so an unseeded run spends its time in
//! the framer and rarely reaches reassembly. `seeds/recv_serial/` holds
//! well-formed streams (one fragment, two out of order, a packet queued while
//! `ping` waits, a `+ERR`, a data field full of commas and CR/LF); each of the
//! first three ends in a completed `LinkFrame`. Pass the directory after the
//! working corpus, which libFuzzer reads both from and writes only to the
//! first:
//!
//! ```text
//! cargo fuzz run recv_serial corpus/recv_serial seeds/recv_serial -- -max_total_time=300
//! ```
#![no_main]

use std::collections::VecDeque;

use futures::FutureExt;
use libfuzzer_sys::fuzz_target;
use rylr998::RylrClient;
use wayfinder::interfaces::link::LinkError;
use wayfinder::link::LinkT;

/// A serial port whose inbound bytes are the fuzzer's input. It never pends,
/// so every driver future completes on its first poll, and an empty port is
/// end of stream (`read` returns 0, which `read_exact` reports as an error).
struct Stream(VecDeque<u8>);

impl embedded_io::ErrorType for Stream {
    type Error = embedded_io::ErrorKind;
}

impl embedded_io_async::Read for Stream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let n = buf.len().min(self.0.len());
        for (slot, b) in buf.iter_mut().zip(self.0.drain(..n)) {
            *slot = b;
        }
        Ok(n)
    }
}

impl embedded_io_async::Write for Stream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        Ok(buf.len())
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&schedule, stream)) = data.split_first() else {
        return;
    };
    let Ok(mut client) = RylrClient::new(Stream(stream.iter().copied().collect())) else {
        return;
    };
    for call in 0.. {
        let ping = call < 8 && schedule & (1 << call) != 0;
        let done = if ping {
            let result = client
                .ping()
                .now_or_never()
                .expect("the stream never pends");
            matches!(result, Err(rylr998::LoraError::Io))
        } else {
            match client
                .recv()
                .now_or_never()
                .expect("the stream never pends")
            {
                Ok(received) => {
                    let _ = (received.frame.protocol.get(), received.frame.payload.len());
                    false
                }
                Err(e) => matches!(e, LinkError::Io),
            }
        };
        if done {
            break;
        }
    }
});
