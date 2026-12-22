//! Which neighbours have shown they hear this node, on which interface (design
//! 30, `docs/design/implemented/30-open-mesh-link-symmetry.md`), and how often
//! (design 41, `docs/design/implemented/41-path-reception-ratio.md`).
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
    /// Which of our last 16 emissions it echoed, per interface: bit `k` is the
    /// emission `k` before the one [`at`](Self::at) counts.
    bits: [u16; IFS],
    /// The value of [`LinkSymmetry::count`] that `bits` is aligned to.
    at: [u16; IFS],
    /// Interfaces it has echoed an emission on, at any time.
    held: u16,
    /// Interfaces where we send no OGMs, so it has nothing to echo there.
    exempt: u16,
}

/// `bits` aligned to `at`, re-aligned to the emission `count`.
fn shifted(bits: u16, count: u16, at: u16) -> u16 {
    bits.checked_shl(count.wrapping_sub(at).into()).unwrap_or(0)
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
    /// Emissions so far on each interface, wrapping. Evidence is aligned to it
    /// lazily, so that an emission costs nothing per neighbour.
    count: [u16; IFS],
    table: FnvIndexMap<Mac, Evidence<IFS>, N>,
}

impl<const N: usize, const IFS: usize> LinkSymmetry<N, IFS> {
    /// One bit per interface has to fit the masks.
    const FITS: () = assert!(IFS <= u16::BITS as usize);
    /// One bit per emission in the window has to fit [`Evidence::bits`].
    const WINDOW_FITS: () = assert!(MAX_MISSED_ECHOES <= u16::BITS as usize);

    pub(crate) fn new() -> Self {
        let () = Self::FITS;
        let () = Self::WINDOW_FITS;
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
        self.count[iface] = self.count[iface].wrapping_add(1);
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

    /// The interfaces it echoed an emission on that is still inside the window.
    /// The newest bit set is always a real echo ([`echo`](Self::echo)), so this
    /// lapses when the last of those leaves the window.
    fn echoed_mask(&self, e: &Evidence<IFS>) -> u16 {
        let mut mask = 0;
        for iface in 0..IFS {
            if e.held & (1 << iface) != 0 && self.window(e, iface) != 0 {
                mask |= 1 << iface;
            }
        }
        mask
    }

    /// `e`'s bits on `iface`, aligned to the newest emission and cut to those
    /// still in the window.
    fn window(&self, e: &Evidence<IFS>, iface: usize) -> u16 {
        let len = self.ring[iface].len() as u32;
        let sent = u16::MAX.checked_shr(u16::BITS - len).unwrap_or(0);
        shifted(e.bits[iface], self.count[iface], e.at[iface]) & sent
    }

    /// `neighbor` echoed our `seqno`. Ignored unless that number is still in a
    /// window, which also names the interface it proves.
    ///
    /// The first echo on an interface counts every older emission as heard: the
    /// neighbour was not known then, and unknown is not bad. Newer ones are
    /// left unheard, so the newest bit set is always a real echo.
    pub(crate) fn echo(&mut self, neighbor: Mac, seqno: u32, has_path: impl Fn(Mac) -> bool) {
        let Some((iface, back)) = self
            .ring
            .iter()
            .enumerate()
            .find_map(|(i, ring)| Some((i, ring.iter().rev().position(|s| *s == seqno)?)))
        else {
            return;
        };
        let count = self.count[iface];
        let Some(e) = self.entry(neighbor, has_path) else {
            return;
        };
        let heard = if e.held & (1 << iface) == 0 {
            u16::MAX << back
        } else {
            1 << back
        };
        e.bits[iface] = shifted(e.bits[iface], count, e.at[iface]) | heard;
        e.at[iface] = count;
        e.held |= 1 << iface;
    }

    /// How many of our recent emissions `neighbor` echoed, out of how many, on
    /// the interface where that share is highest.
    ///
    /// The newest emission counts only once echoed, so that a reply still in
    /// flight does not read as a loss. `None` means unknown, not bad: it has
    /// echoed nothing yet, or only shares interfaces where we send no OGMs.
    pub(crate) fn echo_ratio(&self, neighbor: Mac) -> Option<(u8, u8)> {
        let e = self.table.get(&neighbor)?;
        let mut best: Option<(u8, u8)> = None;
        for iface in 0..IFS {
            if e.held & !e.exempt & (1 << iface) == 0 {
                continue;
            }
            let bits = self.window(e, iface);
            let in_flight = u8::from(bits & 1 == 0);
            let window = (self.ring[iface].len() as u8).saturating_sub(in_flight);
            if window == 0 {
                continue;
            }
            let echoed = bits.count_ones() as u8;
            let better = |(e, w): (u8, u8)| {
                u16::from(echoed) * u16::from(w) > u16::from(e) * u16::from(window)
            };
            if best.is_none_or(better) {
                best = Some((echoed, window));
            }
        }
        best
    }

    /// Bring entries whose bits have all left the window up to date.
    ///
    /// The distance to the emission counter wraps: left alone, a neighbour
    /// silent for 65,536 emissions would read as having just echoed them, and
    /// be verified again with no echo. Must run more often than that, which
    /// [`BatmanEngine::purge_stale`](crate::BatmanEngine::purge_stale) does.
    pub(crate) fn realign(&mut self) {
        for e in self.table.values_mut() {
            for ((bits, at), count) in e.bits.iter_mut().zip(&mut e.at).zip(self.count) {
                if u32::from(count.wrapping_sub(*at)) >= u16::BITS {
                    *bits = 0;
                    *at = count;
                }
            }
        }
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
                bits: [0; IFS],
                at: self.count,
                held: 0,
                exempt: 0,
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
