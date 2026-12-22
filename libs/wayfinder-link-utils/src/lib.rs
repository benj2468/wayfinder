//! Shared small-MTU fragmentation/reassembly for `LinkT` drivers whose medium
//! caps on-air payload well below [`wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN`]
//! (LoRa, BLE advertising, ...). Originally implemented once for
//! `libs/rylr998`; extracted here once a second consumer (`libs/blue`)
//! needed the same scheme, generalized over what actually differs per medium:
//! the reassembly key's address type, and the medium's per-fragment payload
//! budget / concurrent-in-flight-message capacity / largest reassembled frame.
//!
//! Each fragment is a 2-byte header prefixed to a slice of the frame's
//! `[dst][src][protocol][payload]` bytes:
//!
//! ```text
//! byte 0: msg_id             (u8, wraps, one per `send()` call)
//! byte 1: (index << 4) | count    index in 0..count, count in 1..=MAX_FRAGMENTS
//! ```
//!
//! Non-final fragments always carry exactly `FRAG_PAYLOAD` frame-content
//! bytes (a const generic each consumer picks), so a fragment's byte offset
//! is `index * FRAG_PAYLOAD` — reassembly needs no per-fragment length
//! bookkeeping, only the last fragment is short.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use tracing::trace;
use wayfinder::interfaces::link::LinkMetrics;

mod framing;

pub use framing::Framing;
pub use framing::LINK_HEADER_LEN;
pub use framing::decode_frame;
pub use framing::short_address_of;

/// Bytes of fragment header prefixed to each on-air fragment's frame-content
/// bytes.
pub const FRAG_HDR_LEN: usize = 2;

/// Largest number of fragments one logical frame may be split into, bounded
/// by the 4-bit `count` field in the packed header byte.
pub const MAX_FRAGMENTS: usize = 15;

/// Pack a fragment header: `msg_id` plus `index`/`count` packed one nibble
/// each. `count` must be in `1..=MAX_FRAGMENTS` and `index` in `0..count`.
pub fn pack_header(msg_id: u8, index: usize, count: usize) -> [u8; FRAG_HDR_LEN] {
    debug_assert!((1..=MAX_FRAGMENTS).contains(&count));
    debug_assert!(index < count);
    [msg_id, ((index as u8) << 4) | (count as u8)]
}

/// Physical-layer reassembly key: a medium-specific sender address (e.g. a
/// LoRa module's 16-bit `AT+ADDRESS`, or a BLE advertiser address) plus the
/// sender-chosen message id. Uniqueness requires distinct nodes to report
/// distinct `addr` values on receive — true by construction for an address
/// the medium itself assigns (BLE), or a deployment requirement the driver
/// must document (RYLR998's configured `AT+ADDRESS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragKey<A> {
    /// The medium-specific sender address reported alongside the fragment.
    pub addr: A,
    /// The sender-chosen message id carried in the fragment header.
    pub msg_id: u8,
}

/// A decoded 2-byte fragment header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragHeader {
    /// The sender-chosen message id.
    pub msg_id: u8,
    /// This fragment's index, `0..count`.
    pub index: u8,
    /// Total number of fragments in the message.
    pub count: u8,
}

/// Parse `[msg_id][index<<4|count]` plus body from `bytes`. `None` if `bytes`
/// is shorter than [`FRAG_HDR_LEN`], the encoded `count` is 0, or
/// `index >= count` — all of which indicate a malformed or adversarial frame
/// rather than a real gap in the sequence.
pub fn parse_fragment(bytes: &[u8]) -> Option<(FragHeader, &[u8])> {
    if bytes.len() < FRAG_HDR_LEN {
        return None;
    }
    let msg_id = bytes[0];
    let index = bytes[1] >> 4;
    let count = bytes[1] & 0x0F;
    if count == 0 || index >= count {
        return None;
    }
    Some((
        FragHeader {
            msg_id,
            index,
            count,
        },
        &bytes[FRAG_HDR_LEN..],
    ))
}

/// One in-flight message: fragments are copied to `index * FRAG_PAYLOAD`
/// offsets in `buf` as they arrive, until all `count` have been seen.
struct Reassembly<A, const MAX_REASSEMBLED_LEN: usize> {
    key: FragKey<A>,
    count: u8,
    /// Bitmask of received fragment indices; bits `0..count` are meaningful.
    have: u16,
    /// One past the highest byte written so far; equals the total length
    /// once the message is complete.
    len: usize,
    buf: [u8; MAX_REASSEMBLED_LEN],
    /// Metrics from the most recently received fragment of this message.
    metrics: LinkMetrics,
}

impl<A: Copy, const MAX_REASSEMBLED_LEN: usize> Reassembly<A, MAX_REASSEMBLED_LEN> {
    fn new(key: FragKey<A>, count: u8) -> Self {
        Self {
            key,
            count,
            have: 0,
            len: 0,
            buf: [0u8; MAX_REASSEMBLED_LEN],
            metrics: LinkMetrics::default(),
        }
    }

    fn is_complete(&self) -> bool {
        let full_mask: u16 = (1u16 << self.count) - 1;
        self.have & full_mask == full_mask
    }
}

/// How far a sender's `msg_id` may run past an incomplete message before that
/// message is given up on.
///
/// An id comes round again after 256 messages, so an incomplete one must be
/// gone well before then or it lends its bytes to a stranger. Far more than
/// any medium here reorders by: each sends one frame's fragments back to back.
const MAX_MSG_ID_LAG: u8 = 32;

/// The fragment that completed a message, remembered so that a repeat of it is
/// recognised.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Completion<A> {
    key: FragKey<A>,
    index: u8,
    /// [`body_hash`] of the fragment. A restarted sender counts from the same
    /// ids again, so the key alone would swallow a new message.
    hash: u32,
}

/// 32-bit FNV-1a of a fragment's body. Tells a repeat from a new message under
/// a reused key; it is no defence against someone choosing the bytes, who
/// gains nothing by having their own fragment ignored.
fn body_hash(body: &[u8]) -> u32 {
    body.iter().fold(0x811c_9dc5, |hash, &b| {
        (hash ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// Bounded reassembly table, keyed by [`FragKey`]. Evicts the oldest
/// in-flight message when a new key arrives and the table is already at
/// `MAX_REASSEMBLIES` — the same category of capacity-bound eviction
/// `OgmAuth.neighbors` uses in `wayfinder::auth`, though that one settles for
/// always overwriting slot 0 rather than tracking true arrival order.
///
/// No wall clock exists in `no_std`, so an incomplete message is given up on
/// by its sender's progress instead: once that sender's `msg_id` is more than
/// `MAX_MSG_ID_LAG` away. Capacity alone is not enough — on a *good* link so
/// few messages are left incomplete that one survives until its id wraps.
///
/// That rule needs this node to *hear* the sender move on, so two cases can
/// still join bytes from two messages. A sender that goes unheard until its id
/// is back within `MAX_MSG_ID_LAG` of the leftover is taken to have barely
/// moved, and so is one that restarts and reuses an id that close. Both take a
/// leftover, a gap and a matching id. The `msg_id` alone cannot tell them from
/// an ordinary late fragment.
///
/// Generic over the medium: `A` is the reassembly key's address type,
/// `MAX_REASSEMBLIES` the number of concurrent in-flight messages tracked,
/// `FRAG_PAYLOAD` the medium's per-fragment content budget, and
/// `MAX_REASSEMBLED_LEN` the largest frame that can be reassembled.
pub struct Reassembler<
    A,
    const MAX_REASSEMBLIES: usize,
    const FRAG_PAYLOAD: usize,
    const MAX_REASSEMBLED_LEN: usize,
> {
    /// Invariant: always ordered oldest-arrival-first. `accept` is the only
    /// mutator and preserves this by construction — new entries are always
    /// `push`ed at the back, eviction always `remove(0)`s the front, and an
    /// in-place mismatched-count reset (see `accept`) deliberately does *not*
    /// reorder, so a reset slot keeps its original arrival-order position for
    /// eviction purposes.
    entries: heapless::Vec<Reassembly<A, MAX_REASSEMBLED_LEN>, MAX_REASSEMBLIES>,
    /// The most recent completions, oldest first; see [`Completion`].
    completed: heapless::Deque<Completion<A>, MAX_REASSEMBLIES>,
}

impl<A, const MAX_REASSEMBLIES: usize, const FRAG_PAYLOAD: usize, const MAX_REASSEMBLED_LEN: usize>
    Default for Reassembler<A, MAX_REASSEMBLIES, FRAG_PAYLOAD, MAX_REASSEMBLED_LEN>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<A, const MAX_REASSEMBLIES: usize, const FRAG_PAYLOAD: usize, const MAX_REASSEMBLED_LEN: usize>
    Reassembler<A, MAX_REASSEMBLIES, FRAG_PAYLOAD, MAX_REASSEMBLED_LEN>
{
    /// A fresh, empty reassembly table.
    ///
    /// # Panics (compile-time)
    ///
    /// If `MAX_REASSEMBLIES == 0` (the first `accept()` would otherwise
    /// index-panic evicting from an empty table) or if `MAX_REASSEMBLED_LEN`
    /// exceeds what `MAX_FRAGMENTS` fragments of `FRAG_PAYLOAD` bytes each
    /// could ever assemble (the largest message this instantiation claims to
    /// support would then be structurally unreachable). Checked here, inside
    /// the generic function every consumer unconditionally calls, rather
    /// than left to each consumer to remember as an external assertion.
    pub fn new() -> Self {
        const { assert!(MAX_REASSEMBLIES > 0) };
        const { assert!(MAX_REASSEMBLED_LEN <= MAX_FRAGMENTS * FRAG_PAYLOAD) };
        // Catches the one transposition the assert above misses: swapping
        // `FRAG_PAYLOAD` and `MAX_REASSEMBLED_LEN` still satisfies it, then
        // places fragment `n` at `n * FRAG_PAYLOAD` in a buffer smaller than
        // one fragment — every multi-fragment message is refused, silently
        // and totally.
        const { assert!(FRAG_PAYLOAD <= MAX_REASSEMBLED_LEN) };
        Self {
            entries: heapless::Vec::new(),
            completed: heapless::Deque::new(),
        }
    }
}

impl<A, const MAX_REASSEMBLIES: usize, const FRAG_PAYLOAD: usize, const MAX_REASSEMBLED_LEN: usize>
    Reassembler<A, MAX_REASSEMBLIES, FRAG_PAYLOAD, MAX_REASSEMBLED_LEN>
where
    A: Copy + Eq + core::fmt::Debug,
{
    /// Feed one fragment. On completion, copy the assembled frame bytes into
    /// `out` and drop the entry, returning `(len, metrics)` — `metrics` from
    /// whichever fragment completed the message. Otherwise `None`.
    ///
    /// A fragment no conforming sender produces is rejected without touching
    /// the table, so it cannot occupy a slot and evict a real message:
    ///
    /// - `count == 0` or `index >= count`;
    /// - a `count` above `MAX_REASSEMBLED_LEN.div_ceil(FRAG_PAYLOAD)` — the
    ///   most any frame this table can hold needs. The wire's 4-bit field
    ///   allows 15, so a larger claim would open a slot that never completes.
    ///   This also bounds the `1u16 << count` shift in
    ///   `Reassembly::is_complete` for a hand-constructed `FragHeader`;
    /// - a body over `FRAG_PAYLOAD`, or a *non-final* body under it — every
    ///   fragment but the last is full, and a short one would leave a
    ///   zero-filled hole in a frame of plausible length;
    /// - an offset whose body would land past `MAX_REASSEMBLED_LEN`.
    ///
    /// A duplicate index for an already-buffered message is silently ignored
    /// — the first copy wins. So is an exact repeat of the fragment that
    /// completed a recent message: a medium that puts each fragment on the air
    /// several times would otherwise deliver a one-fragment message once per
    /// repeat, and open a slot nothing will fill after a longer one. A key
    /// whose declared `count` differs from what's already buffered is treated
    /// as a fresh message reusing that key (e.g. after `msg_id` wraps) and
    /// resets the slot rather than merging.
    pub fn accept(
        &mut self,
        key: FragKey<A>,
        hdr: &FragHeader,
        body: &[u8],
        metrics: LinkMetrics,
        out: &mut [u8],
    ) -> Option<(usize, LinkMetrics)> {
        let off = hdr.index as usize * FRAG_PAYLOAD;
        let is_final = hdr.index + 1 == hdr.count;
        if hdr.count == 0
            || hdr.index >= hdr.count
            || hdr.count as usize > MAX_REASSEMBLED_LEN.div_ceil(FRAG_PAYLOAD)
            || body.len() > FRAG_PAYLOAD
            || (!is_final && body.len() != FRAG_PAYLOAD)
            || off + body.len() > MAX_REASSEMBLED_LEN
        {
            trace!(
                ?key,
                index = hdr.index,
                count = hdr.count,
                "drop: malformed fragment header"
            );
            return None;
        }

        // Give up on this sender's messages from too long ago, before one of
        // them can be taken for the message now reusing its id. Signed, so a
        // fragment arriving late counts as near rather than 255 ahead.
        self.entries.retain(|e| {
            let lag = key.msg_id.wrapping_sub(e.key.msg_id) as i8;
            e.key.addr != key.addr || lag.unsigned_abs() <= MAX_MSG_ID_LAG
        });

        let completion = Completion {
            key,
            index: hdr.index,
            hash: body_hash(body),
        };
        if self.completed.iter().any(|c| *c == completion) {
            trace!(
                ?key,
                index = hdr.index,
                "drop: repeat of a completed message"
            );
            return None;
        }

        let slot = match self.entries.iter().position(|e| e.key == key) {
            Some(i) if self.entries[i].count == hdr.count => i,
            Some(i) => {
                trace!(
                    ?key,
                    old_count = self.entries[i].count,
                    new_count = hdr.count,
                    "drop: mismatched fragment count, resetting reassembly slot"
                );
                self.entries[i] = Reassembly::new(key, hdr.count);
                i
            }
            None => {
                if self.entries.is_full() {
                    trace!(
                        evicted_key = ?self.entries[0].key,
                        ?key,
                        "capacity eviction: dropping incomplete fragment reassembly"
                    );
                    self.entries.remove(0);
                }
                trace!(?key, count = hdr.count, "starting new fragment reassembly");
                self.entries
                    .push(Reassembly::new(key, hdr.count))
                    .unwrap_or_else(|_| unreachable!("just ensured room above"));
                self.entries.len() - 1
            }
        };

        let entry = &mut self.entries[slot];
        let bit = 1u16 << hdr.index;
        if entry.have & bit == 0 {
            entry.buf[off..off + body.len()].copy_from_slice(body);
            entry.have |= bit;
            entry.len = entry.len.max(off + body.len());
        } else {
            trace!(?key, index = hdr.index, "drop: duplicate fragment index");
        }
        entry.metrics = metrics;

        if entry.is_complete() {
            let entry = self.entries.remove(slot);
            trace!(?key, len = entry.len, "fragment reassembly complete");
            out[..entry.len].copy_from_slice(&entry.buf[..entry.len]);
            if self.completed.is_full() {
                self.completed.pop_front();
            }
            // Cannot fail: a full ring just made room.
            let _ = self.completed.push_back(completion);
            Some((entry.len, entry.metrics))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_header_packs_nibbles() {
        assert_eq!(pack_header(7, 0, 1), [7, 0x01]);
        assert_eq!(pack_header(7, 0, 2), [7, 0x02]);
        assert_eq!(pack_header(7, 1, 2), [7, 0x12]);
        assert_eq!(pack_header(0xff, 14, 15), [0xff, 0xEF]);
    }

    // ── parse_fragment ──────────────────────────────────────────────

    #[test]
    fn parse_fragment_valid() {
        let hdr = pack_header(3, 1, 2);
        let bytes = [hdr[0], hdr[1], 0xAA, 0xBB];
        let (parsed, body) = parse_fragment(&bytes).unwrap();
        assert_eq!(
            parsed,
            FragHeader {
                msg_id: 3,
                index: 1,
                count: 2
            }
        );
        assert_eq!(body, &[0xAA, 0xBB]);
    }

    #[test]
    fn parse_fragment_rejects_short_input() {
        assert!(parse_fragment(&[]).is_none());
        assert!(parse_fragment(&[5]).is_none());
    }

    #[test]
    fn parse_fragment_rejects_zero_count() {
        // header byte 0x00: index=0, count=0.
        assert!(parse_fragment(&[5, 0x00, 1, 2]).is_none());
    }

    #[test]
    fn parse_fragment_rejects_index_ge_count() {
        // header byte 0x22: index=2, count=2 -- index must be < count.
        assert!(parse_fragment(&[5, 0x22, 1, 2]).is_none());
    }

    // ── Reassembler ──────────────────────────────────────────────────
    //
    // Exercised via a concrete instantiation matching rylr998's real
    // constants (u16-keyed, FRAG_PAYLOAD=178, MAX_REASSEMBLIES=4,
    // MAX_REASSEMBLED_LEN=512) — the same values/expectations the original
    // rylr998-local test suite used, so this extraction is a pure refactor.

    const FRAG_PAYLOAD: usize = 178;
    const MAX_REASSEMBLED_LEN: usize = 512;
    const MAX_REASSEMBLIES: usize = 4;
    type TestReassembler = Reassembler<u16, MAX_REASSEMBLIES, FRAG_PAYLOAD, MAX_REASSEMBLED_LEN>;

    fn key(addr: u16, msg_id: u8) -> FragKey<u16> {
        FragKey { addr, msg_id }
    }

    fn metrics(rssi: i16) -> LinkMetrics {
        LinkMetrics {
            rssi_dbm: Some(rssi),
            snr_db: None,
            quality: None,
        }
    }

    #[test]
    fn accept_completes_single_fragment_message() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; 16];
        let hdr = FragHeader {
            msg_id: 0,
            index: 0,
            count: 1,
        };
        let result = r.accept(key(1, 0), &hdr, &[1, 2, 3], metrics(-40), &mut out);
        assert_eq!(result, Some((3, metrics(-40))));
        assert_eq!(&out[..3], &[1, 2, 3]);
    }

    #[test]
    fn accept_out_of_order_fragments_complete() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];

        let frag0 = [0xAAu8; FRAG_PAYLOAD];
        let frag1 = [0xBBu8; 5];
        let hdr0 = FragHeader {
            msg_id: 0,
            index: 0,
            count: 2,
        };
        let hdr1 = FragHeader {
            msg_id: 0,
            index: 1,
            count: 2,
        };

        // Fragment 1 arrives first: incomplete, nothing returned yet.
        assert_eq!(
            r.accept(key(1, 0), &hdr1, &frag1, metrics(-50), &mut out),
            None
        );
        // Fragment 0 arrives second, completing the message.
        let (len, m) = r
            .accept(key(1, 0), &hdr0, &frag0, metrics(-40), &mut out)
            .expect("message should complete");
        assert_eq!(len, FRAG_PAYLOAD + 5);
        assert_eq!(&out[..FRAG_PAYLOAD], &frag0[..]);
        assert_eq!(&out[FRAG_PAYLOAD..len], &frag1[..]);
        assert_eq!(
            m,
            metrics(-40),
            "metrics from the fragment that completed it"
        );
    }

    #[test]
    fn accept_duplicate_index_is_ignored() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let hdr0 = FragHeader {
            msg_id: 0,
            index: 0,
            count: 2,
        };
        let hdr1 = FragHeader {
            msg_id: 0,
            index: 1,
            count: 2,
        };
        let original = [0xAAu8; FRAG_PAYLOAD];
        let duplicate = [0xCCu8; FRAG_PAYLOAD];

        assert_eq!(
            r.accept(key(1, 0), &hdr0, &original, metrics(-40), &mut out),
            None
        );
        // A second, different-content fragment 0 must not overwrite the first.
        assert_eq!(
            r.accept(key(1, 0), &hdr0, &duplicate, metrics(-40), &mut out),
            None
        );
        let (len, _) = r
            .accept(key(1, 0), &hdr1, &[4, 5], metrics(-40), &mut out)
            .unwrap();
        assert_eq!(len, FRAG_PAYLOAD + 2);
        assert_eq!(
            &out[..FRAG_PAYLOAD],
            &original[..],
            "original fragment 0 data preserved, duplicate ignored"
        );
        assert_eq!(&out[FRAG_PAYLOAD..len], &[4, 5]);
    }

    #[test]
    fn accept_rejects_oversized_body() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let hdr = FragHeader {
            msg_id: 0,
            index: 0,
            count: 2,
        };
        let too_big = [0u8; FRAG_PAYLOAD + 1];
        assert_eq!(
            r.accept(key(1, 0), &hdr, &too_big, metrics(0), &mut out),
            None
        );
        assert!(
            r.entries.is_empty(),
            "an oversized body must not create a table entry"
        );
    }

    /// The largest message the reassembler can actually complete: exactly
    /// `MAX_REASSEMBLED_LEN` bytes, split into the maximum number of
    /// full-size fragments plus a short final one (3 fragments at
    /// `FRAG_PAYLOAD` = 178 bytes here: 2 full + one 156-byte tail). Nothing
    /// with a higher declared `index` can ever complete regardless of `count`
    /// or body size, since a fragment's offset is always
    /// `index * FRAG_PAYLOAD` and `MAX_REASSEMBLED_LEN` bounds it — the wire
    /// format's nominal `count` ceiling of `MAX_FRAGMENTS` (15) is therefore
    /// never actually reachable in practice.
    #[test]
    fn accept_completes_largest_reassemblable_message() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let count = MAX_REASSEMBLED_LEN.div_ceil(FRAG_PAYLOAD) as u8;

        let mut last = None;
        for index in 0..count {
            let start = index as usize * FRAG_PAYLOAD;
            let end = core::cmp::min(start + FRAG_PAYLOAD, MAX_REASSEMBLED_LEN);
            let body = vec![index; end - start];
            let hdr = FragHeader {
                msg_id: 0,
                index,
                count,
            };
            last = r.accept(key(1, 0), &hdr, &body, metrics(0), &mut out);
        }

        let (len, _) = last.expect("final fragment should complete the message");
        assert_eq!(len, MAX_REASSEMBLED_LEN);
        for index in 0..count {
            let start = index as usize * FRAG_PAYLOAD;
            let end = core::cmp::min(start + FRAG_PAYLOAD, MAX_REASSEMBLED_LEN);
            assert!(out[start..end].iter().all(|&b| b == index));
        }
    }

    /// A hand-constructed `FragHeader` (bypassing `parse_fragment`, whose
    /// 4-bit wire field can never encode `count > 15 == MAX_FRAGMENTS`) with
    /// an out-of-range `count` must be rejected rather than overflow the
    /// `1u16 << count` shift in `Reassembly::is_complete`.
    #[test]
    fn accept_rejects_count_above_max_fragments() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; 16];
        let bad = FragHeader {
            msg_id: 0,
            index: 0,
            count: (MAX_FRAGMENTS + 1) as u8,
        };
        assert_eq!(
            r.accept(key(1, 0), &bad, &[1, 2], metrics(-40), &mut out),
            None
        );
        assert!(
            r.entries.is_empty(),
            "an oversized count must not create a table entry"
        );
    }

    #[test]
    fn accept_rejects_malformed_header() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; 16];
        let bad = FragHeader {
            msg_id: 0,
            index: 2,
            count: 2,
        };
        assert_eq!(
            r.accept(key(1, 0), &bad, &[1, 2], metrics(-40), &mut out),
            None
        );
        assert!(
            r.entries.is_empty(),
            "malformed input must not create a table entry"
        );
    }

    #[test]
    fn accept_evicts_oldest_when_capacity_full() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let hdr0 = FragHeader {
            msg_id: 0,
            index: 0,
            count: 2,
        };
        let hdr1 = FragHeader {
            msg_id: 0,
            index: 1,
            count: 2,
        };

        let first = [1u8; FRAG_PAYLOAD];

        // Fill the table with MAX_REASSEMBLIES (4) distinct, incomplete messages.
        for addr in 0..4u16 {
            r.accept(key(addr, 0), &hdr0, &first, metrics(0), &mut out);
        }
        assert_eq!(r.entries.len(), 4);

        // A 5th distinct key evicts the oldest (addr 0).
        r.accept(key(4, 0), &hdr0, &first, metrics(0), &mut out);
        assert_eq!(r.entries.len(), 4);

        // addr 0's second fragment now completes nothing: its prior state
        // was evicted, so this looks like a fresh, still-incomplete message.
        assert_eq!(r.accept(key(0, 0), &hdr1, &[2], metrics(0), &mut out), None);
        // addr 4, inserted after eviction, still completes normally (offset
        // for index 1 is FRAG_PAYLOAD, so total length is FRAG_PAYLOAD + 1).
        assert_eq!(
            r.accept(key(4, 0), &hdr1, &[2], metrics(0), &mut out),
            Some((FRAG_PAYLOAD + 1, metrics(0)))
        );
    }

    /// A header can be individually well-formed (`index < count`, body within
    /// `FRAG_PAYLOAD`) yet still declare an offset past the reassembly
    /// buffer's end (e.g. `index=10, count=15`: `10 * FRAG_PAYLOAD = 1180 >
    /// MAX_REASSEMBLED_LEN`). Nothing on the wire ties `count` to
    /// `MAX_REASSEMBLED_LEN` — only `send()`'s own emitted fragments respect
    /// that relationship — so a crafted or corrupted on-air fragment must be
    /// rejected here, not panic.
    #[test]
    fn accept_rejects_out_of_range_offset() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let hdr = FragHeader {
            msg_id: 0,
            index: 10,
            count: 15,
        };
        let body = [0u8; FRAG_PAYLOAD];
        assert_eq!(r.accept(key(1, 0), &hdr, &body, metrics(0), &mut out), None);
        assert!(
            r.entries.is_empty(),
            "an out-of-range fragment must not create a table entry"
        );
    }

    /// A `count` no frame of `MAX_REASSEMBLED_LEN` bytes could need is
    /// refused before it takes a slot. The wire's 4-bit field allows 15, but
    /// only `MAX_REASSEMBLED_LEN.div_ceil(FRAG_PAYLOAD)` (3 here) can ever
    /// complete, so a larger claim opens a slot that never does — a free
    /// eviction of a real message for anyone in range.
    #[test]
    fn accept_rejects_a_count_no_frame_could_need() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let most = MAX_REASSEMBLED_LEN.div_ceil(FRAG_PAYLOAD) as u8;
        let body = [0u8; FRAG_PAYLOAD];

        let too_many = FragHeader {
            msg_id: 0,
            index: 0,
            count: most + 1,
        };
        assert_eq!(
            r.accept(key(1, 0), &too_many, &body, metrics(0), &mut out),
            None
        );
        assert!(
            r.entries.is_empty(),
            "an impossible count must not create a table entry"
        );

        let largest = FragHeader {
            msg_id: 0,
            index: 0,
            count: most,
        };
        r.accept(key(1, 0), &largest, &body, metrics(0), &mut out);
        assert_eq!(r.entries.len(), 1, "the largest real count is accepted");
    }

    /// Every fragment but the last carries exactly `FRAG_PAYLOAD` bytes — the
    /// offset arithmetic depends on it — so a short non-final fragment is
    /// refused rather than leaving a zero-filled hole in a frame of plausible
    /// length. The final fragment may be short.
    #[test]
    fn accept_rejects_a_short_non_final_fragment() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let hdr0 = FragHeader {
            msg_id: 0,
            index: 0,
            count: 2,
        };
        let hdr1 = FragHeader {
            msg_id: 0,
            index: 1,
            count: 2,
        };

        assert_eq!(
            r.accept(
                key(1, 0),
                &hdr0,
                &[0u8; FRAG_PAYLOAD - 1],
                metrics(0),
                &mut out
            ),
            None
        );
        assert!(
            r.entries.is_empty(),
            "a short non-final fragment must not create a table entry"
        );

        assert_eq!(r.accept(key(1, 0), &hdr1, &[7], metrics(0), &mut out), None);
        let (len, _) = r
            .accept(key(1, 0), &hdr0, &[0u8; FRAG_PAYLOAD], metrics(0), &mut out)
            .expect("full first fragment plus a short tail completes");
        assert_eq!(len, FRAG_PAYLOAD + 1);
    }

    #[test]
    fn accept_mismatched_count_resets_slot() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; 16];

        // Start a 3-fragment message, only fragment 0 arrives.
        let stale_hdr = FragHeader {
            msg_id: 0,
            index: 0,
            count: 3,
        };
        assert_eq!(
            r.accept(
                key(1, 0),
                &stale_hdr,
                &[1u8; FRAG_PAYLOAD],
                metrics(0),
                &mut out
            ),
            None
        );

        // Same key, but a brand-new single-fragment message (e.g. msg_id
        // reused this key's slot) -- must reset, not merge, and complete
        // immediately since count == 1.
        let fresh_hdr = FragHeader {
            msg_id: 0,
            index: 0,
            count: 1,
        };
        let (len, _) = r
            .accept(key(1, 0), &fresh_hdr, &[9, 9], metrics(0), &mut out)
            .expect("fresh single-fragment message should complete immediately");
        assert_eq!(len, 2);
        assert_eq!(&out[..2], &[9, 9]);
    }

    /// Feed the two fragments of message `msg_id`, every byte of which is
    /// `fill`, skipping the indices in `lost`. Returns the frames completed.
    fn feed_two(
        r: &mut TestReassembler,
        addr: u16,
        msg_id: u8,
        fill: u8,
        lost: &[u8],
    ) -> Vec<Vec<u8>> {
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let mut frames = Vec::new();
        for (index, len) in [(0, FRAG_PAYLOAD), (1, 5)] {
            if lost.contains(&index) {
                continue;
            }
            let hdr = FragHeader {
                msg_id,
                index,
                count: 2,
            };
            let body = vec![fill; len];
            if let Some((len, _)) = r.accept(key(addr, msg_id), &hdr, &body, metrics(0), &mut out) {
                frames.push(out[..len].to_vec());
            }
        }
        frames
    }

    /// `msg_id` comes round again after 256 frames. A message that lost a
    /// fragment the first time round must not lend its bytes to the one
    /// reusing its id: the result would parse, carry the right addresses and
    /// hold two messages' data.
    #[test]
    fn accept_does_not_mix_a_message_with_one_from_before_the_id_wrapped() {
        let mut r = TestReassembler::new();
        assert!(feed_two(&mut r, 1, 7, 0xAA, &[1]).is_empty());
        for msg_id in (8..=255).chain(0..7) {
            assert_eq!(feed_two(&mut r, 1, msg_id, 0x55, &[]).len(), 1);
        }
        assert_eq!(
            feed_two(&mut r, 1, 7, 0xBB, &[]),
            vec![vec![0xBB; FRAG_PAYLOAD + 5]]
        );
    }

    /// Giving up on a sender's old message is about that sender alone, and
    /// leaves its recent ones: fragments of neighbouring messages may arrive
    /// out of order, across the id's wrap too.
    #[test]
    fn accept_keeps_recent_and_other_senders_messages() {
        let mut r = TestReassembler::new();
        assert!(feed_two(&mut r, 2, 100, 0xCC, &[1]).is_empty());
        assert!(feed_two(&mut r, 1, 255, 0xAA, &[1]).is_empty());
        assert!(feed_two(&mut r, 1, 0, 0xBB, &[1]).is_empty());
        assert_eq!(r.entries.len(), 3);
        for (addr, msg_id, fill) in [(1, 255, 0xAA), (1, 0, 0xBB), (2, 100, 0xCC)] {
            assert_eq!(
                feed_two(&mut r, addr, msg_id, fill, &[0]),
                vec![vec![fill; FRAG_PAYLOAD + 5]]
            );
        }
    }

    /// An incomplete message outlives exactly [`MAX_MSG_ID_LAG`] ids of its
    /// sender's progress, counted either way: hearing a newer id, or a late
    /// fragment of an older one.
    #[test]
    fn accept_gives_up_on_a_message_one_id_past_the_lag() {
        let first = 200u8;
        for (heard, survives) in [
            (first.wrapping_add(MAX_MSG_ID_LAG), true),
            (first.wrapping_add(MAX_MSG_ID_LAG + 1), false),
            (first.wrapping_sub(MAX_MSG_ID_LAG), true),
            (first.wrapping_sub(MAX_MSG_ID_LAG + 1), false),
        ] {
            let mut r = TestReassembler::new();
            assert!(feed_two(&mut r, 1, first, 0xAA, &[1]).is_empty());
            assert_eq!(feed_two(&mut r, 1, heard, 0x55, &[]).len(), 1);
            assert_eq!(
                feed_two(&mut r, 1, first, 0xAA, &[0]).len(),
                usize::from(survives),
                "id {first} after hearing id {heard}"
            );
        }
    }

    /// A medium that puts each fragment on the air several times (BLE
    /// advertising) delivers its message once, and the repeats that trail the
    /// completed message do not open a slot nothing will ever fill.
    #[test]
    fn accept_ignores_repeats_of_the_fragment_that_completed_a_message() {
        let mut r = TestReassembler::new();
        let mut out = [0u8; MAX_REASSEMBLED_LEN];
        let single = FragHeader {
            msg_id: 3,
            index: 0,
            count: 1,
        };
        let completed = (0..7)
            .filter(|_| {
                r.accept(key(1, 3), &single, &[1, 2, 3], metrics(0), &mut out)
                    .is_some()
            })
            .count();
        assert_eq!(completed, 1, "a one-fragment message is delivered once");

        assert_eq!(feed_two(&mut r, 1, 4, 0xAA, &[]).len(), 1);
        assert!(feed_two(&mut r, 1, 4, 0xAA, &[0]).is_empty());
        assert!(r.entries.is_empty(), "the repeat opened no slot");
    }

    /// A sender that restarted counts its ids from the beginning again, so an
    /// id seen a moment ago may carry a new message. Only an exact repeat is
    /// ignored.
    #[test]
    fn accept_delivers_a_new_message_under_a_just_used_id() {
        let mut r = TestReassembler::new();
        assert_eq!(feed_two(&mut r, 1, 0, 0xAA, &[]).len(), 1);
        assert_eq!(
            feed_two(&mut r, 1, 0, 0xBB, &[]),
            vec![vec![0xBB; FRAG_PAYLOAD + 5]]
        );
    }
}
