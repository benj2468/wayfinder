//! The unicasts this node relayed last, so that it notices one coming back.
//!
//! A packet that returns went round a routing loop. Left alone, every packet
//! of the flow goes round until its TTL runs out, and on a shared channel those
//! frames drown the OGMs that would end the loop (wf-f4yk, wf-laeb).

use interfaces::frame::Mac;
use interfaces::time::Millis;

/// How many packets are remembered. A loop of a few hops brings a packet back
/// after a few others, and once the first is caught the loop is over.
pub(crate) const REMEMBERED: usize = 8;

/// The fewest hops a loop takes off the TTL. A relay never hands a packet back
/// to the neighbour it came from, so no loop has two nodes. An application's
/// repeat of the same bytes rarely comes three hops later than the last.
const SHORTEST_LOOP: u8 = 3;

/// How much of a packet is hashed. Enough for the headers that tell two
/// packets of one flow apart (IPv6 and UDP end 68 bytes in), and it keeps the
/// cost the same for a full-size frame.
const HASHED: usize = 96;

/// Where a packet's fields after the TTL start, in every type `handle_unicast`
/// relays: past the type, the version and the TTL.
const AFTER_TTL: usize = 3;

/// What [`RelayLog::pass`] makes of a packet that is about to be relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pass {
    /// Not one this node remembers.
    First,
    /// It came back once.
    Returned {
        /// The neighbour it was relayed to before.
        via: Mac,
        /// When it was relayed there.
        sent: Millis,
    },
    /// It came back again after leaving by another path.
    ReturnedAgain,
}

#[derive(Debug, Clone, Copy)]
struct Relayed {
    packet: u32,
    next: Mac,
    sent: Millis,
    ttl: u8,
    returned: bool,
}

/// A ring of the last [`REMEMBERED`] relayed packets.
#[derive(Debug)]
pub(crate) struct RelayLog {
    relayed: [Option<Relayed>; REMEMBERED],
    oldest: u8,
}

impl RelayLog {
    pub(crate) const fn new() -> Self {
        Self {
            relayed: [None; REMEMBERED],
            oldest: 0,
        }
    }

    /// What names a packet at every hop: a 32-bit FNV-1a hash of its length and
    /// its first [`HASHED`] bytes after the TTL, the only field a relay changes.
    pub(crate) fn name(packet: &[u8]) -> u32 {
        let len = (packet.len() as u16).to_be_bytes();
        len.iter()
            .chain(packet.iter().skip(AFTER_TTL).take(HASHED))
            .fold(0x811c_9dc5, |hash, byte| {
                (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
            })
    }

    /// Whether this node has relayed `packet`, now at `ttl`, before.
    ///
    /// A return is remembered at its new TTL, so the next copy to arrive with
    /// that TTL is a [`First`](Pass::First). Otherwise an application that
    /// sends the same bytes on a route three hops longer than it was would
    /// lose them all, not one.
    pub(crate) fn pass(&mut self, packet: u32, ttl: u8) -> Pass {
        match self
            .relayed
            .iter_mut()
            .flatten()
            .find(|r| r.packet == packet)
        {
            Some(r) if ttl.saturating_add(SHORTEST_LOOP) <= r.ttl => {
                r.ttl = ttl;
                if r.returned {
                    Pass::ReturnedAgain
                } else {
                    Pass::Returned {
                        via: r.next,
                        sent: r.sent,
                    }
                }
            }
            _ => Pass::First,
        }
    }

    /// Remember that `packet`, which arrived with `ttl`, went to `next`
    /// at `sent`. `returned` says that it had come back.
    pub(crate) fn note(&mut self, packet: u32, ttl: u8, next: Mac, sent: Millis, returned: bool) {
        let entry = Relayed {
            packet,
            next,
            sent,
            ttl,
            returned,
        };
        if let Some(known) = self
            .relayed
            .iter_mut()
            .flatten()
            .find(|r| r.packet == packet)
        {
            *known = entry;
        } else if let Some(slot) = self.relayed.get_mut(usize::from(self.oldest)) {
            *slot = Some(entry);
            self.oldest = (self.oldest + 1) % REMEMBERED as u8;
        }
    }
}
