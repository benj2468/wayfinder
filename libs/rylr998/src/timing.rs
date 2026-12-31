//! How long the module may take to answer, for whoever bounds the wait.
//!
//! This crate has no timer, so [`RylrClient`](crate::RylrClient) waits for a
//! reply for as long as its future is polled. Its caller has one, and drops the
//! future after these.

use core::time::Duration;

use crate::Bandwidth;
use crate::CodingRate;
use crate::SpreadingFactory;
use crate::air;

/// How long a module may take to answer a command that puts nothing on the air,
/// and the margin a send gets on top of its airtime.
///
/// A healthy module answers in milliseconds; this only has to tell a slow one
/// from one that will never answer.
pub const REPLY_ALLOWANCE: Duration = Duration::from_secs(3);

/// An upper bound on how long the largest packet the module sends is on the
/// air, from the LoRa airtime formula.
///
/// Whether `+OK` arrives before or after the transmission, a reply later than
/// this plus [`REPLY_ALLOWANCE`] is not coming.
pub fn max_airtime(sf: SpreadingFactory, bw: Bandwidth, cr: CodingRate, preamble: u8) -> Duration {
    let sf = sf as u32;
    let bandwidth_hz = match bw {
        Bandwidth::Khz125 => 125_000,
        Bandwidth::Khz250 => 250_000,
        Bandwidth::Khz500 => 500_000,
    };
    let bits = 8 * (air::HEADER_LEN + air::MAX_PAYLOAD_LEN) as u32 + 44;
    // `sf - 2` data bits per symbol is the low-data-rate mode, the slowest.
    let payload_symbols = 8 + bits.div_ceil(4 * (sf - 2)) * (cr as u32 + 4);
    // The sync word and start delimiter add 4.25 symbols, rounded up.
    let symbols = u32::from(preamble) + 5 + payload_symbols;
    Duration::from_secs(u64::from(symbols << sf)) / bandwidth_hz
}

/// How long to let the mesh link send a frame of `frame_len` bytes, link header
/// included, before deciding the module will never answer: every fragment's
/// airtime, plus [`REPLY_ALLOWANCE`] for each.
#[cfg(feature = "link")]
pub fn send_limit(
    sf: SpreadingFactory,
    bw: Bandwidth,
    cr: CodingRate,
    preamble: u8,
    frame_len: usize,
) -> Duration {
    let fragments = frame_len.div_ceil(crate::FRAG_PAYLOAD);
    (REPLY_ALLOWANCE + max_airtime(sf, bw, cr, preamble)) * fragments as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The airtime bound sits above the real figure and not wildly so: a
    /// 245-byte packet at SF7/125 kHz/CR45 takes about 0.4 s on the air.
    #[test]
    fn max_airtime_is_a_close_upper_bound() {
        let fast = max_airtime(
            SpreadingFactory::Sf7,
            Bandwidth::Khz125,
            CodingRate::Cr45,
            12,
        );
        assert!(fast > Duration::from_millis(380), "{fast:?}");
        assert!(fast < Duration::from_millis(800), "{fast:?}");

        let slowest = max_airtime(
            SpreadingFactory::Sf11,
            Bandwidth::Khz125,
            CodingRate::Cr48,
            12,
        );
        assert!(slowest > Duration::from_secs(7), "{slowest:?}");
        assert!(slowest < Duration::from_secs(12), "{slowest:?}");
    }
}
