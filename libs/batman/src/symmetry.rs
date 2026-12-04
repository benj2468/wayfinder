//! Which neighbours have shown they hear this node, on which interface (design
//! 30, `docs/design/implemented/30-open-mesh-link-symmetry.md`).
//!
//! Only an open mesh reads this: an authenticated one already has a round trip
//! per neighbour in its next-hop proof.

use heapless::Deque;
use heapless::index_map::FnvIndexMap;
use interfaces::frame::Mac;

use crate::MAX_MISSED_ECHOES;

/// What one neighbour has shown, per interface of ours.
#[derive(Debug, Clone, Copy)]
struct Evidence<const IFS: usize> {
    /// The latest of our sequence numbers it echoed, per interface.
    seqno: [u32; IFS],
    /// Interfaces whose `seqno` slot has been written.
    held: u16,
    /// Interfaces where we send no OGMs, so it has nothing to echo there.
    exempt: u16,
    /// PROTOTYPE (design 41): which of our last 16 emissions per interface it
    /// echoed, bit k = the emission `k` before the one numbered `at`.
    bits: [u16; IFS],
    /// The emission count `bits` is aligned to.
    at: [u16; IFS],
}

/// The sequence numbers recently sent on each interface, and the neighbours
/// that have echoed one.
///
/// A sidecar keyed by neighbour MAC rather than a field of the originator
/// record: it describes a neighbour, so evicting an originator must not
/// unverify anything.
pub(crate) struct LinkSymmetry<const N: usize, const IFS: usize> {
    ring: [Deque<u32, MAX_MISSED_ECHOES>; IFS],
    /// The last sequence number pushed on any ring, so that an interface whose
    /// emission was suppressed does not take another interface's number.
    noted: u32,
    /// PROTOTYPE: emissions per interface, wrapping.
    count: [u16; IFS],
    table: FnvIndexMap<Mac, Evidence<IFS>, N>,
}

impl<const N: usize, const IFS: usize> LinkSymmetry<N, IFS> {
    /// One bit per interface has to fit the masks.
    const FITS: () = assert!(IFS <= u16::BITS as usize);

    pub(crate) fn new() -> Self {
        let () = Self::FITS;
        Self {
            ring: core::array::from_fn(|_| Deque::new()),
            noted: 0,
            count: [0; IFS],
            table: FnvIndexMap::new(),
        }
    }

    /// Record that `seqno` went out on `iface`. Returns `true` when an older
    /// number left the window, which can unverify a neighbour.
    pub(crate) fn emitted(&mut self, iface: usize, seqno: u32) -> bool {
        if seqno == self.noted {
            return false;
        }
        let Some(ring) = self.ring.get_mut(iface) else {
            return false;
        };
        self.noted = seqno;
        if let Some(c) = self.count.get_mut(iface) {
            *c = c.wrapping_add(1);
        }
        let dropped = ring.is_full() && ring.pop_front().is_some();
        // Cannot fail: a full ring was just popped.
        let _ = ring.push_back(seqno);
        dropped
    }

    /// The interfaces `neighbor` is verified on, one bit each.
    pub(crate) fn verified_mask(&self, neighbor: Mac) -> u16 {
        self.table
            .get(&neighbor)
            .map_or(0, |e| e.exempt | self.echoed_mask(e))
    }

    /// The interfaces whose echoed number is still inside the window.
    fn echoed_mask(&self, e: &Evidence<IFS>) -> u16 {
        let mut mask = 0;
        for (k, (ring, seqno)) in self.ring.iter().zip(e.seqno).enumerate() {
            if e.held & (1 << k) != 0 && ring.iter().any(|s| *s == seqno) {
                mask |= 1 << k;
            }
        }
        mask
    }

    /// `neighbor` echoed our `seqno`. Ignored unless that number is still in a
    /// window, which also names the interface it proves.
    pub(crate) fn echo(&mut self, neighbor: Mac, seqno: u32, has_path: impl Fn(Mac) -> bool) {
        let Some(iface) = self
            .ring
            .iter()
            .position(|ring| ring.iter().any(|s| *s == seqno))
        else {
            return;
        };
        let live = self.table.get(&neighbor).map_or(0, |e| self.echoed_mask(e));
        let count = self.count[iface];
        let k = self.ring[iface]
            .iter()
            .position(|s| *s == seqno)
            .map(|pos| (self.ring[iface].len() - 1 - pos) as u32);
        let Some(e) = self.entry(neighbor, has_path) else {
            return;
        };
        let bit = 1 << iface;
        // PROTOTYPE: mark the emission echoed.
        if let Some(k) = k {
            let shift = u32::from(count.wrapping_sub(e.at[iface]));
            e.bits[iface] = e.bits[iface].checked_shl(shift).unwrap_or(0) | (1u16 << k);
            e.at[iface] = count;
        }
        // A late echo of an older number must not shorten the window.
        let older = live & bit != 0 && (seqno.wrapping_sub(e.seqno[iface]) as i32) < 0;
        if !older {
            e.seqno[iface] = seqno;
            e.held |= bit;
        }
    }

    /// PROTOTYPE (design 41): the best fraction of our recent emissions on
    /// any one interface that `neighbor` echoed, as `(echoed, window)`.
    /// `None` when it has no entry or no interface has a window. The newest
    /// emission counts only once echoed, so a reply in flight is not a loss.
    pub(crate) fn echo_ratio(&self, neighbor: Mac) -> Option<(u32, u32)> {
        let e = self.table.get(&neighbor)?;
        let mut best: Option<(u32, u32)> = None;
        for k in 0..IFS {
            let n = self.ring[k].len() as u32;
            if n == 0 || e.exempt & (1 << k) != 0 {
                continue;
            }
            let shift = u32::from(self.count[k].wrapping_sub(e.at[k]));
            let bits = e.bits[k].checked_shl(shift).unwrap_or(0);
            let mask: u16 = if n >= 16 { u16::MAX } else { (1u16 << n) - 1 };
            let mut bits = bits & mask;
            let mut den = n;
            if bits & 1 == 0 {
                bits &= !1;
                den -= 1;
            }
            if den == 0 {
                continue;
            }
            let num = bits.count_ones();
            if best.is_none_or(|(bn, bd)| num * bd > bn * den) {
                best = Some((num, den));
            }
        }
        best
    }

    /// Count `neighbor` as verified on `iface`, where we send no OGMs.
    pub(crate) fn exempt(&mut self, neighbor: Mac, iface: usize, has_path: impl Fn(Mac) -> bool) {
        if iface < IFS
            && let Some(e) = self.entry(neighbor, has_path)
        {
            e.exempt |= 1 << iface;
        }
    }

    /// `neighbor`'s entry, creating it if there is room. A full table gives up
    /// only a lapsed entry: displacing a live one would flap routes on every
    /// emission once neighbours outnumber entries.
    fn entry(
        &mut self,
        neighbor: Mac,
        has_path: impl Fn(Mac) -> bool,
    ) -> Option<&mut Evidence<IFS>> {
        if !self.table.contains_key(&neighbor) {
            if self.table.len() >= N {
                let lapsed = self
                    .table
                    .iter()
                    .find(|(m, e)| self.echoed_mask(e) == 0 && (e.exempt == 0 || !has_path(**m)))
                    .map(|(m, _)| *m)?;
                self.table.remove(&lapsed);
            }
            let blank = Evidence {
                seqno: [0; IFS],
                held: 0,
                exempt: 0,
                // Unknown is not bad: a new neighbour starts as if it had
                // echoed everything, and earns its ratio from here on.
                bits: [u16::MAX; IFS],
                at: self.count,
            };
            self.table.insert(neighbor, blank).ok()?;
        }
        self.table.get_mut(&neighbor)
    }

    /// Drop every exempt mark on `iface`.
    pub(crate) fn clear_exempt(&mut self, iface: usize) {
        if iface < IFS {
            for e in self.table.values_mut() {
                e.exempt &= !(1 << iface);
            }
        }
    }

    /// Drop the exempt marks of neighbours no path runs through any more.
    pub(crate) fn retain_exempt(&mut self, has_path: impl Fn(Mac) -> bool) {
        for (neighbor, e) in self.table.iter_mut() {
            if !has_path(*neighbor) {
                e.exempt = 0;
            }
        }
    }

    /// Forget everything about `neighbor`.
    pub(crate) fn forget(&mut self, neighbor: Mac) {
        self.table.remove(&neighbor);
    }

    /// Forget every neighbour. The windows are kept: they record what this node
    /// sent, which stays true.
    pub(crate) fn clear(&mut self) {
        self.table.clear();
    }
}
