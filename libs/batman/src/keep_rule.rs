//! **Measurement build for design 63. Not for merging.**
//!
//! Picks, from the environment, which row a full originator table drops, and
//! logs every eviction so that a run can say what was dropped and why:
//!
//! - `WF_KEEP_RULE`: a name in [`rule`]; unset is #564's order.
//! - `WF_SLOTS`: how many originators the table holds, up to its capacity.
extern crate std;

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::vec::Vec;

use interfaces::frame::Mac;
use interfaces::time::Millis;

use crate::OriginatorRecord;

/// The rules design 63 §3 compares, in its order, then §4's tie-breaker.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rule {
    Oldest,
    Used,
    Throughput,
    Senders,
    NextHops,
    Quality,
    Sum,
    UsedThenQuality,
    UsedThenSenders,
    /// wf-l485 as shipped: `UsedThenSenders` with the one-byte count.
    UsedThenM4x2,
}

fn rule() -> Rule {
    static RULE: OnceLock<Rule> = OnceLock::new();
    *RULE.get_or_init(|| match std::env::var("WF_KEEP_RULE").as_deref() {
        Err(_) | Ok("used") => Rule::Used,
        Ok("main") => Rule::Oldest,
        Ok("throughput") => Rule::Throughput,
        Ok("senders") => Rule::Senders,
        Ok("next-hops") => Rule::NextHops,
        Ok("quality") => Rule::Quality,
        Ok("sum") => Rule::Sum,
        Ok("used-quality") => Rule::UsedThenQuality,
        Ok("used-senders") => Rule::UsedThenSenders,
        Ok("used-m4x2") => Rule::UsedThenM4x2,
        Ok(other) => panic!("unknown WF_KEEP_RULE {other}"),
    })
}

/// How many originators the table holds in this run.
pub(crate) fn slots(capacity: usize) -> usize {
    static SLOTS: OnceLock<usize> = OnceLock::new();
    capacity.min(*SLOTS.get_or_init(|| {
        std::env::var("WF_SLOTS").map_or(usize::MAX, |s| s.parse().expect("WF_SLOTS is a number"))
    }))
}

/// What was asked of one row since it was admitted, counted in the
/// originator's own OGMs, as `idle_rounds` is.
struct Demand {
    admitted: Millis,
    round: u32,
    /// Packets toward it, halved at each of its OGMs.
    packets: f64,
    used: bool,
    /// Who handed us a packet for it, and in which round last. This node
    /// itself is `None`.
    senders: HashMap<Option<Mac>, u32>,
    /// wf-l485's `OriginatorRecord::senders` byte, kept the same way.
    m4x2: u8,
}

impl Demand {
    /// Neighbours that sent through us within the last three rounds.
    fn live_senders(&self) -> usize {
        self.senders
            .values()
            .filter(|&&r| self.round - r < 3)
            .count()
    }
}

/// Per-engine demand for every row the rules other than #564's need.
#[derive(Default)]
pub(crate) struct Demands(HashMap<Mac, Demand>);

/// One eviction for room.
#[derive(Clone, Copy, Debug)]
pub struct Eviction {
    /// The node whose table was full.
    pub node: Mac,
    /// The engine clock, ms.
    pub at_ms: u32,
    /// The originator dropped.
    pub victim: Mac,
    /// Whether it was silent (design 62).
    pub silent: bool,
    /// Its `idle_rounds`; 255 is never used since admission.
    pub idle_rounds: u8,
    /// Whether it carried any packet since it was admitted.
    pub used: bool,
    /// How long it had held the row, ms.
    pub held_ms: u32,
}

static EVICTIONS: Mutex<Vec<Eviction>> = Mutex::new(Vec::new());

/// Every eviction since the last call, from every engine in the process.
pub fn take_evictions() -> Vec<Eviction> {
    std::mem::take(&mut EVICTIONS.lock().expect("not poisoned"))
}

impl Demands {
    pub(crate) fn admitted(&mut self, orig: Mac, now: Millis) {
        self.0.insert(
            orig,
            Demand {
                admitted: now,
                round: 0,
                packets: 0.0,
                used: false,
                senders: HashMap::new(),
                m4x2: 0,
            },
        );
    }

    pub(crate) fn round(&mut self, orig: Mac) {
        if let Some(d) = self.0.get_mut(&orig) {
            d.round += 1;
            d.packets /= 2.0;
            d.m4x2 <<= 4;
        }
    }

    pub(crate) fn used(&mut self, node: Mac, orig: Mac, from: Option<Mac>) {
        if let Some(d) = self.0.get_mut(&orig) {
            d.m4x2 |= sender_bit(from.unwrap_or(node));
            d.packets += 1.0;
            d.used = true;
            d.senders.insert(from, d.round);
        }
    }

    /// The row to drop. Every rule but `main` drops silent rows first, and
    /// breaks its last ties by the longest unheard.
    pub(crate) fn victim<'a>(
        &self,
        node: Mac,
        now: Millis,
        rows: impl Iterator<Item = &'a OriginatorRecord>,
        silent: impl Fn(&OriginatorRecord) -> bool,
    ) -> Option<Mac> {
        let rows: Vec<&OriginatorRecord> = rows.collect();
        let packets =
            |r: &OriginatorRecord| self.0.get(&r.neighbor_ident).map_or(0.0, |d| d.packets);
        let senders = |r: &OriginatorRecord| {
            self.0
                .get(&r.neighbor_ident)
                .map_or(0, Demand::live_senders) as f64
        };
        let next_hops = |r: &OriginatorRecord| {
            rows.iter()
                .filter(|o| o.best_next_hop == Some(r.neighbor_ident))
                .count() as f64
        };
        let most =
            |f: &dyn Fn(&OriginatorRecord) -> f64| rows.iter().map(|r| f(r)).fold(1.0f64, f64::max);
        let (max_packets, max_senders, max_next_hops) = match rule() {
            Rule::Sum => (most(&packets), most(&senders), most(&next_hops)),
            _ => (1.0, 1.0, 1.0),
        };
        let quality = |r: &OriginatorRecord| f64::from(r.max_tq);
        // Higher is kept.
        let score = |r: &OriginatorRecord| -> f64 {
            let idle = f64::from(r.idle_rounds);
            match rule() {
                Rule::Oldest => 0.0,
                Rule::Used => -idle,
                Rule::Throughput => packets(r),
                Rule::Senders => senders(r),
                Rule::NextHops => next_hops(r),
                Rule::Quality => quality(r),
                Rule::Sum => {
                    1.0 / (1.0 + idle)
                        + packets(r) / max_packets
                        + senders(r) / max_senders
                        + next_hops(r) / max_next_hops
                        + quality(r) / 255.0
                }
                Rule::UsedThenQuality => -idle * 256.0 + quality(r),
                Rule::UsedThenSenders => -idle * 256.0 + senders(r),
                Rule::UsedThenM4x2 => {
                    let m = self.0.get(&r.neighbor_ident).map_or(0, |d| d.m4x2);
                    -idle * 256.0 + f64::from(sender_count(m))
                }
            }
        };
        let gone = |r: &OriginatorRecord| rule() != Rule::Oldest && silent(r);
        let victim = rows.iter().copied().max_by(|a, b| {
            gone(a)
                .cmp(&gone(b))
                .then(score(b).total_cmp(&score(a)))
                .then(
                    now.elapsed_since(a.last_heard)
                        .cmp(&now.elapsed_since(b.last_heard)),
                )
        })?;
        let demand = self.0.get(&victim.neighbor_ident);
        EVICTIONS.lock().expect("not poisoned").push(Eviction {
            node,
            at_ms: now.elapsed_since(Millis::default()),
            victim: victim.neighbor_ident,
            silent: silent(victim),
            idle_rounds: victim.idle_rounds,
            used: demand.is_some_and(|d| d.used),
            held_ms: demand.map_or(0, |d| now.elapsed_since(d.admitted)),
        });
        Some(victim.neighbor_ident)
    }
}

/// `libs/batman/src/lib.rs`'s `sender_bit` in wf-l485 (#735), verbatim.
fn sender_bit(sender: Mac) -> u8 {
    let h = sender.0.iter().fold(0u8, |h, b| h.rotate_left(3) ^ b);
    1 << (h.wrapping_mul(0x9d) >> 6)
}

/// `libs/batman/src/lib.rs`'s `sender_count` in wf-l485 (#735), verbatim.
fn sender_count(senders: u8) -> u32 {
    ((senders | senders >> 4) & 0x0f).count_ones()
}
