//! Fuzz [`blue::BleLink`]'s receive path: a scanned advertisement's
//! mesh-tagged manufacturer data, submitted through [`blue::BleReportSink`]
//! and consumed by `LinkT::recv`. That is the format-tag parse, the
//! fragment header, the embedded origin `Mac`, the choice between the legacy
//! and extended reassemblers (two strides over one reassembly buffer), and the
//! `LinkFrame` cast of a completed frame, all from bytes anyone in radio range
//! can put on the air.
//!
//! It drives the public `LinkT` rather than the crate's internal parse so
//! nothing here has to be made `pub` for the fuzzer. `NrfBleLink` repeats the
//! same dispatch over the same `frame` helpers, so what this finds there it
//! finds for both backends. What it does not reach is `ad::find_mesh_fragment`,
//! the nRF backend's own AD-structure scan, which is crate-private.
//!
//! **One input is a sequence of reports on a fresh link**, each prefixed by a
//! length byte (`[len][report][len][report]…`, the last one taking whatever
//! remains), so a multi-fragment message, a legacy and an extended message
//! from one origin, and a reassembly-slot eviction are all reachable from one
//! input, and a crash reproduces from that input alone.
#![no_main]

use blue::BleAddr;
use blue::BleAdvFormat;
use blue::BleAdvertiser;
use blue::BleLink;
use blue::BleSendMode;
use futures::FutureExt;
use libfuzzer_sys::fuzz_target;
use wayfinder::interfaces::link::LinkError;
use wayfinder::link::LinkT;

/// An advertiser that sends nothing. Only the receive side is under test.
struct Silent;

impl BleAdvertiser for Silent {
    async fn advertise(&self, _: BleAdvFormat, _: &[u8]) -> Result<(), LinkError> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let (mut link, sink) = BleLink::new(Silent, BleSendMode::Legacy);
    let mut rest = data;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len).min(tail.len());
        let (report, tail) = tail.split_at(len);
        rest = tail;
        sink.submit(BleAddr::from([0; 6]), Some(-60), report);
        // Drain what this report completed. `recv` keeps reading reports
        // until a frame completes, so once the queue is empty it is pending
        // and `now_or_never` drops it: the queue's `recv` is cancel-safe.
        // A malformed completed frame is an `Err` the driver drops quietly,
        // which is fine. A panic is the finding.
        while let Some(result) = link.recv().now_or_never() {
            if let Ok(received) = result {
                let _ = (received.frame.protocol.get(), received.frame.payload.len());
            }
        }
    }
});
