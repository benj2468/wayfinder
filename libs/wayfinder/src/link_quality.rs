//! Per-(neighbor, interface) link-quality tracking used to bias the egress
//! interface decision toward the radio with the best observed signal.
//!
//! The table maintains a single exponentially-weighted moving average of
//! normalized quality (0..=255) for each `(neighbor, iface_idx)` pair the
//! router has seen.  On every received frame the router calls [`observe`]
//! with a normalized sample; on every egress decision it calls
//! [`best_interface_among`], which prefers a link that is still being heard,
//! then the faster [`LinkSpeed`], then the stronger signal (design 52).
//!
//! Quality is normalized at the point of update: drivers that already know
//! how to produce a 0..=255 quality can set [`LinkMetrics::quality`]
//! directly, and otherwise [`normalize_quality`] maps RSSI/SNR into the same
//! space.  A driver that sets the field owns the mapping outright — see that
//! field's docs for the scale it must land on.
//!
//! [`observe`]: LinkQualityTable::observe
//! [`best_interface_among`]: LinkQualityTable::best_interface_among

use core::cmp::Reverse;

use heapless::Vec as HVec;
use interfaces::frame::MeshIdentifier;
use interfaces::link::LinkMetrics;
use interfaces::time::Millis;
use tracing::debug;

use crate::link::LinkSpeed;

/// Maximum number of distinct `(neighbor, iface_idx)` entries tracked.
///
/// Sized to comfortably cover small mesh deployments while keeping the
/// per-router footprint bounded for embedded targets.
pub const LINK_QUALITY_CAPACITY: usize = 64;

/// EWMA blending weight as a power-of-two divisor.  With `EWMA_SHIFT = 2`
/// the update is `new = (sample + 3 * prev) / 4`, i.e. alpha = 1/4 — heavy
/// smoothing while still responding to sustained signal changes within a
/// few OGM intervals.
const EWMA_SHIFT: u16 = 2;

/// The measured quality below which a link's speed stops counting in its
/// favour, so a fast link that is nearly dead loses to a slow one that works.
///
/// An eighth of the scale; on [`normalize_quality`]'s curve, about -111 dBm.
const NEARLY_DEAD_QUALITY: u8 = 32;

/// How many of an interface's longest OGM intervals (`i_max`) a neighbour may
/// be silent on it before that link ranks below any it is still heard on.
///
/// Trickle never waits longer than one `i_max`, so this forgives two losses in
/// a row.
const QUIET_INTERVALS: u32 = 3;

/// How long a row survives with nothing heard, in milliseconds. A row this old
/// has long been quiet; dropping it keeps its stamp far from
/// [`Millis::elapsed_since`]'s 24.8-day limit, past which it would read fresh.
const SILENT_ROW_CEILING_MS: u32 = 24 * 60 * 60 * 1000;

/// [`LinkQualityRecord::keepalive_gap_ms`] once a single keep-alive was heard.
const NO_GAP_YET: u32 = u32::MAX;

/// What the egress decision needs to know about one interface.
#[derive(Debug, Clone, Copy)]
pub struct EgressLink {
    /// How fast the interface is.
    pub speed: LinkSpeed,
    /// The interface's `i_max` in milliseconds: the longest a neighbour's OGMs are expected to
    /// be apart there, assuming both ends are configured alike.
    pub i_max_ms: u32,
}

/// One row in the link-quality table.
#[derive(Debug, Clone, Copy)]
pub struct LinkQualityRecord<Ident> {
    /// The neighbor whose link quality this row describes.
    pub neighbor: Ident,
    /// The physical interface this neighbor was observed on.
    pub iface_idx: usize,
    /// EWMA-smoothed quality on the 0..=255 scale, or `None` when this link
    /// has never carried a physical-layer measurement.
    ///
    /// `None` is not "quality zero": a metric-less transport (raw L2, UDP,
    /// Unix) has no signal to report on any frame, and a wired neighbor is
    /// typically excellent. Callers must render it as *unknown* and must not
    /// substitute a number for it — the row still exists, so a neighbor heard
    /// only over such a link is listed rather than hidden.
    ///
    /// Between links of the same [`LinkSpeed`] the ordering does the right
    /// thing: `None < Some(0)`, so an unmeasurable link does not outrank one
    /// that reported a real value.
    pub ewma_quality: Option<u8>,
    /// Number of frames received on this `(neighbor, interface)` pair,
    /// counting those that carried no measurement.  Saturates at `u32::MAX`.
    ///
    /// Not the number of samples in the EWMA — an unmeasured frame is evidence
    /// the neighbor is *there*, which is worth reporting even though it moves
    /// no average.
    pub sample_count: u32,
    /// When a frame from this neighbor last arrived on this interface.
    pub last_heard: Millis,
    /// When a keep-alive from this neighbor last arrived on this interface.
    /// Meaningful only while [`keepalive_gap_ms`](Self::keepalive_gap_ms) is
    /// not zero.
    pub last_keepalive: Millis,
    /// The longest recent gap between this neighbor's keep-alives on this
    /// interface, in milliseconds: each new one shrinks the held value by an
    /// eighth unless its own gap is longer. `0` means none was heard here, and
    /// `u32::MAX` that one was and there is no gap yet.
    pub keepalive_gap_ms: u32,
}

impl<Ident> LinkQualityRecord<Ident> {
    /// How long this link may be silent before its keep-alives say it is gone,
    /// or `None` while no gap between them has been learned.
    ///
    /// The sender draws each gap from `[I/2, I)`, so twice the longest one
    /// heard bounds its interval, and two keep-alives lost in a row stay
    /// within three of those.
    fn keepalive_budget_ms(&self) -> Option<u32> {
        match self.keepalive_gap_ms {
            0 | NO_GAP_YET => None,
            gap_ms => Some(gap_ms.saturating_mul(2 * batman::MAX_MISSED_KEEPALIVES)),
        }
    }

    /// How good this row's link is, larger being better: still heard, then
    /// speed, then measured quality. See
    /// [`best_interface_among`](LinkQualityTable::best_interface_among).
    fn rank(&self, now: Millis, link: EgressLink) -> (bool, LinkSpeed, Option<u8>) {
        let ogm_budget_ms = link.i_max_ms.saturating_mul(QUIET_INTERVALS);
        let budget_ms = self
            .keepalive_budget_ms()
            .map_or(ogm_budget_ms, |ms| ms.min(ogm_budget_ms));
        let heard = now.elapsed_since(self.last_heard) <= budget_ms;
        let speed = match self.ewma_quality {
            Some(q) if q < NEARLY_DEAD_QUALITY => LinkSpeed::Slow,
            _ => link.speed,
        };
        (heard, speed, self.ewma_quality)
    }
}

/// Fixed-capacity table of per-(neighbor, interface) link-quality estimates.
pub struct LinkQualityTable<Ident: MeshIdentifier, const CAP: usize = LINK_QUALITY_CAPACITY> {
    entries: HVec<LinkQualityRecord<Ident>, CAP>,
}

impl<Ident: MeshIdentifier, const CAP: usize> Default for LinkQualityTable<Ident, CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Ident: MeshIdentifier, const CAP: usize> LinkQualityTable<Ident, CAP> {
    /// Create an empty table at this profile's capacity.
    pub fn new() -> Self {
        Self {
            entries: HVec::new(),
        }
    }

    /// Drop every `(neighbor, interface)` quality record, restoring an empty
    /// table.  Used when routing state is invalidated wholesale, e.g. on a
    /// runtime authentication change.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Drop every row whose neighbor `is_live` reports `false` for, taking all
    /// of that neighbor's `(neighbor, iface_idx)` entries with it.  Called
    /// after the routing engine purges stale originators, so a neighbor's
    /// link-quality rows can never outlive its presence in the routing table
    /// (otherwise inspection APIs would keep reporting a neighbor as reachable
    /// long after the routing table has forgotten it).
    pub fn retain_live(&mut self, mut is_live: impl FnMut(Ident) -> bool) {
        self.entries.retain(|e| {
            let live = is_live(e.neighbor);
            if !live {
                debug!(
                    neighbor = ?e.neighbor,
                    iface_idx = e.iface_idx,
                    sample_count = e.sample_count,
                    "dropping link-quality entry: neighbor no longer routed or allowed"
                );
            }
            live
        });
    }

    /// Drop every row nothing has been heard on for a day. Call periodically,
    /// far more often than every 24.8 days: see [`SILENT_ROW_CEILING_MS`]. A
    /// keep-alive cadence as old is forgotten for the same reason.
    pub fn expire_silent(&mut self, now: Millis) {
        self.entries
            .retain(|e| now.elapsed_since(e.last_heard) < SILENT_ROW_CEILING_MS);
        for e in &mut self.entries {
            if now.elapsed_since(e.last_keepalive) >= SILENT_ROW_CEILING_MS {
                e.keepalive_gap_ms = 0;
            }
        }
    }

    /// Fold a new normalized quality sample for `(neighbor, iface_idx)` into
    /// the table.  Creates a fresh entry if the pair has not been seen
    /// before. At capacity that evicts the entry an egress decision would want
    /// last ([`best_interface_among`](Self::best_interface_among)'s order, by
    /// `link`), and of equals the one silent longest.
    ///
    /// The new entry is always admitted, however weak: its quality clamps the
    /// TQ of the very frame being received.
    ///
    /// `sample` is `None` when the frame carried no physical-layer
    /// measurement.  Such a frame still counts toward `sample_count` — it
    /// proves the neighbor is reachable on this interface — but leaves the
    /// quality estimate untouched, so a metric-less link reports *unknown*
    /// rather than a fabricated zero, and one metric-less frame on a radio
    /// link cannot wipe out an estimate built from real samples.
    ///
    /// Returns whether the table was full, so that another link's record was
    /// replaced to make room for this one.
    pub fn observe(
        &mut self,
        now: Millis,
        neighbor: Ident,
        iface_idx: usize,
        sample: Option<u8>,
        link: impl Fn(usize) -> Option<EgressLink>,
    ) -> bool {
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.neighbor == neighbor && e.iface_idx == iface_idx)
        {
            e.sample_count = e.sample_count.saturating_add(1);
            e.last_heard = now;
            // The link works, so keep-alives this overdue were switched off, or
            // it has just come back. Either way the old cadence says nothing,
            // and kept, it would call the link quiet between every two OGMs.
            if e.keepalive_budget_ms()
                .is_some_and(|budget_ms| now.elapsed_since(e.last_keepalive) > budget_ms)
            {
                e.keepalive_gap_ms = 0;
            }
            if let Some(sample) = sample {
                e.ewma_quality = Some(match e.ewma_quality {
                    // EWMA: new = (sample + (2^k - 1) * prev) / 2^k, k = EWMA_SHIFT.
                    Some(prev) => {
                        let alpha_denom: u16 = 1 << EWMA_SHIFT;
                        ((sample as u16 + (alpha_denom - 1) * prev as u16) / alpha_denom) as u8
                    }
                    // First real measurement on a link that had none: seed the
                    // average verbatim.  Blending against an absent prior would
                    // have to invent one, dragging the estimate toward a value
                    // the radio never reported.
                    None => sample,
                });
            }
            return false;
        }

        let new_entry = LinkQualityRecord {
            neighbor,
            iface_idx,
            ewma_quality: sample,
            sample_count: 1,
            last_heard: now,
            last_keepalive: now,
            keepalive_gap_ms: 0,
        };

        let full = self.entries.push(new_entry).is_err();
        if full {
            let worst = self.entries.iter_mut().min_by_key(|e| {
                let rank = link(e.iface_idx).map(|link| e.rank(now, link));
                (rank, Reverse(now.elapsed_since(e.last_heard)))
            });
            if let Some(worst) = worst {
                *worst = new_entry;
            }
        }
        full
    }

    /// Count the frame just folded in by [`observe`](Self::observe) as one of
    /// `neighbor`'s keep-alives.
    ///
    /// Call it after `observe`, which first forgets a cadence the neighbor has
    /// stopped keeping.
    pub fn note_keepalive(&mut self, now: Millis, neighbor: Ident, iface_idx: usize) {
        let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.neighbor == neighbor && e.iface_idx == iface_idx)
        else {
            return;
        };
        let gap_ms = now.elapsed_since(e.last_keepalive);
        e.keepalive_gap_ms = match e.keepalive_gap_ms {
            0 => NO_GAP_YET,
            NO_GAP_YET => gap_ms,
            // The engine's peak hold, `BatmanEngine::blend_interval_ms`.
            held_ms => gap_ms.max((u64::from(held_ms) * 7 / 8) as u32),
        };
        e.last_keepalive = now;
    }

    /// The interface to reach `neighbor` on, among those `link` describes, or
    /// `None` if it has been heard on none of them. `link` returning `None`
    /// excludes an interface.
    ///
    /// In order (design 52 §3): a link the neighbour is still heard on before
    /// one that has gone quiet, then the faster one, then the better measured
    /// quality. A link measured below [`NEARLY_DEAD_QUALITY`] counts as
    /// [`LinkSpeed::Slow`], so its speed cannot carry it past a slow link that
    /// works.
    ///
    /// A link is quiet after [`QUIET_INTERVALS`] of its `i_max`, or sooner once
    /// the neighbour's keep-alives on it have been missed (design 62, Part C).
    pub fn best_interface_among(
        &self,
        now: Millis,
        neighbor: Ident,
        link: impl Fn(usize) -> Option<EgressLink>,
    ) -> Option<usize> {
        self.entries
            .iter()
            .filter(|e| e.neighbor == neighbor)
            .filter_map(|e| {
                let rank = e.rank(now, link(e.iface_idx)?);
                Some((rank, e.iface_idx))
            })
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, iface_idx)| iface_idx)
    }

    /// The current EWMA-smoothed quality (0..=255) for `(neighbor,
    /// iface_idx)`.  Used to clamp an OGM's advertised TQ by the link we
    /// actually measure to the relaying neighbor (the `local_quality` argument
    /// to `BatmanEngine::handle_rx`).
    ///
    /// `None` covers both "the pair has not been observed" and "observed, but
    /// never measurable" — which the caller wants to treat identically, as *no
    /// clamp*.  Clamping by a metric-less link's fabricated 0 would zero every
    /// TQ that passes through it.
    pub fn quality_for(&self, neighbor: Ident, iface_idx: usize) -> Option<u8> {
        self.entries
            .iter()
            .find(|e| e.neighbor == neighbor && e.iface_idx == iface_idx)
            .and_then(|e| e.ewma_quality)
    }

    /// Borrow the table as a contiguous slice of records.  Used by
    /// inspection APIs (e.g. the management RPC) that need to expose the
    /// full link-quality snapshot to external callers.
    pub fn records(&self) -> &[LinkQualityRecord<Ident>] {
        &self.entries
    }
}

/// Map raw [`LinkMetrics`] to a 0..=255 normalized quality score, or `None`
/// when the frame carried no physical-layer measurement at all.
///
/// When `metrics.quality` is `Some`, it is returned verbatim — the driver
/// has already done the mapping, and [`LinkMetrics::quality`] states the
/// scale it owes.  The conversion stays in the driver deliberately: a native
/// reading is not always RSSI or SNR (the nRF52840 reports an 802.15.4
/// correlator indicator), so mapping it here would mean carrying a per-chip
/// hardware constant in the router.  Otherwise the function applies a default
/// curve tuned for LoRa-like radios:
///
/// * RSSI is mapped linearly across `-120..=-50 dBm` into `0..=255`.
/// * SNR adds a small bias (≈3 quality units per dB, clamped to ±60).
/// * One missing field (but not both) defaults to the worst credible value
///   (`-120 dBm` / `0 dB`), so a partial measurement still scores.
///
/// **All three fields absent returns `None`, not `0`.** That is the case for
/// every frame on a metric-less transport — raw L2, UDP, Unix — where there is
/// no signal to measure rather than a bad one. Scoring it `0` made those links
/// report 0% quality on the management API while carrying traffic perfectly,
/// and would clamp every OGM's TQ through them to zero. In the egress decision
/// `None` ranks below a real measurement on a link of the same speed.
pub fn normalize_quality(metrics: &LinkMetrics) -> Option<u8> {
    if let Some(q) = metrics.quality {
        return Some(q);
    }

    if metrics.rssi_dbm.is_none() && metrics.snr_db.is_none() {
        return None;
    }

    let rssi = metrics.rssi_dbm.unwrap_or(-120);
    let snr = metrics.snr_db.unwrap_or(0);

    let rssi_offset = (rssi as i32 + 120).clamp(0, 70);
    let rssi_score = (rssi_offset * 255 / 70) as i16;

    let snr_bias = ((snr as i16) * 3).clamp(-60, 60);

    Some((rssi_score + snr_bias).clamp(0, 255) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<Ident: MeshIdentifier> LinkQualityTable<Ident> {
        /// Invariant checks for tests: no two rows describe the same
        /// `(neighbor, iface_idx)` pair, and the length matches the
        /// underlying vector.
        fn assert_invariants(&self) {
            for (i, a) in self.entries.iter().enumerate() {
                for b in self.entries.iter().skip(i + 1) {
                    assert!(
                        !(a.neighbor == b.neighbor && a.iface_idx == b.iface_idx),
                        "duplicate (neighbor, iface_idx) entry in table"
                    );
                }
            }
        }

        /// [`observe`](Self::observe) where the interfaces' speeds do not matter.
        fn update(
            &mut self,
            now: Millis,
            neighbor: Ident,
            iface: usize,
            sample: Option<u8>,
        ) -> bool {
            self.observe(now, neighbor, iface, sample, |_| {
                Some(link(LinkSpeed::Slow))
            })
        }

        /// The choice between links that differ in nothing but quality: one
        /// speed, all just heard.
        fn best_interface_for(&self, neighbor: Ident) -> Option<usize> {
            self.best_interface_among(Millis::ZERO, neighbor, |_| Some(link(LinkSpeed::Slow)))
        }

        /// The stored quality cell for a pair: the outer `Option` is "row
        /// exists", the inner one "the row has a measurement".
        fn ewma_for(&self, neighbor: Ident, iface_idx: usize) -> Option<Option<u8>> {
            self.entries
                .iter()
                .find(|e| e.neighbor == neighbor && e.iface_idx == iface_idx)
                .map(|e| e.ewma_quality)
        }

        fn sample_count_for(&self, neighbor: Ident, iface_idx: usize) -> Option<u32> {
            self.entries
                .iter()
                .find(|e| e.neighbor == neighbor && e.iface_idx == iface_idx)
                .map(|e| e.sample_count)
        }
    }

    /// An interface of the given speed on a 10 s `i_max`.
    fn link(speed: LinkSpeed) -> EgressLink {
        EgressLink {
            speed,
            i_max_ms: 10_000,
        }
    }

    /// Interface 0 is a slow radio and interface 1 a fast link.
    fn slow_then_fast(iface: usize) -> Option<EgressLink> {
        Some(link(if iface == 0 {
            LinkSpeed::Slow
        } else {
            LinkSpeed::Fast
        }))
    }

    fn secs(s: u32) -> Millis {
        Millis::from_millis(s * 1000)
    }

    // ── choosing between links of different speeds (design 52) ────────────

    #[test]
    fn a_fast_unmeasured_link_beats_a_strong_slow_one() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(secs(0), 5, 0, Some(255));
        table.update(secs(0), 5, 1, None);
        assert_eq!(
            table.best_interface_among(secs(1), 5, slow_then_fast),
            Some(1)
        );
        table.assert_invariants();
    }

    #[test]
    fn a_nearly_dead_fast_link_loses_to_a_working_slow_one() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(secs(0), 5, 0, Some(NEARLY_DEAD_QUALITY));
        table.update(secs(0), 5, 1, Some(NEARLY_DEAD_QUALITY - 1));
        assert_eq!(
            table.best_interface_among(secs(1), 5, slow_then_fast),
            Some(0)
        );
        // At the threshold its speed counts again.
        table.update(secs(0), 6, 0, Some(255));
        table.update(secs(0), 6, 1, Some(NEARLY_DEAD_QUALITY));
        assert_eq!(
            table.best_interface_among(secs(1), 6, slow_then_fast),
            Some(1)
        );
    }

    #[test]
    fn a_quiet_fast_link_loses_to_a_slow_one_still_heard() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(secs(0), 5, 1, None);
        table.update(secs(30), 5, 0, Some(0));
        // Three 10 s intervals are forgiven; past them it is quiet.
        assert_eq!(
            table.best_interface_among(secs(30), 5, slow_then_fast),
            Some(1)
        );
        assert_eq!(
            table.best_interface_among(secs(31), 5, slow_then_fast),
            Some(0)
        );
        // One frame brings it back.
        table.update(secs(31), 5, 1, None);
        assert_eq!(
            table.best_interface_among(secs(31), 5, slow_then_fast),
            Some(1)
        );
    }

    #[test]
    fn a_neighbour_quiet_everywhere_is_still_reached() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(secs(0), 5, 0, Some(200));
        assert_eq!(
            table.best_interface_among(secs(1000), 5, slow_then_fast),
            Some(0)
        );
    }

    #[test]
    fn an_excluded_interface_is_never_chosen() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(secs(0), 5, 0, Some(200));
        table.update(secs(0), 5, 1, None);
        let only_slow = |i| (i == 0).then(|| link(LinkSpeed::Slow));
        assert_eq!(table.best_interface_among(secs(0), 5, only_slow), Some(0));
        assert_eq!(table.best_interface_among(secs(0), 5, |_| None), None);
    }

    // ── a link that sends keep-alives (design 62, Part C) ─────────────────

    /// A keep-alive from neighbour 5 on the fast link at `ms`.
    fn keepalive(table: &mut LinkQualityTable<u8>, ms: u32) {
        let now = Millis::from_millis(ms);
        table.update(now, 5, 1, None);
        table.note_keepalive(now, 5, 1);
    }

    /// Whether the fast link to neighbour 5 counts as heard at `ms`, against a
    /// slow link that always does. The interfaces' `i_max` is 32 s, so without
    /// keep-alives a link is quiet after 96 s.
    fn fast_link_is_heard(table: &mut LinkQualityTable<u8>, ms: u32) -> bool {
        let now = Millis::from_millis(ms);
        table.update(now, 5, 0, Some(200));
        let link = |iface| {
            slow_then_fast(iface).map(|link| EgressLink {
                i_max_ms: 32_000,
                ..link
            })
        };
        table.best_interface_among(now, 5, link) == Some(1)
    }

    /// The budget is six of the longest gap heard: three keep-alives missed,
    /// each allowed twice the gap because the sender draws it from `[I/2, I)`.
    #[test]
    fn a_link_with_keepalives_is_quiet_after_six_of_their_gaps() {
        let mut table = LinkQualityTable::<u8>::new();
        keepalive(&mut table, 0);
        keepalive(&mut table, 5_000);
        assert!(fast_link_is_heard(&mut table, 35_000));
        assert!(!fast_link_is_heard(&mut table, 35_001));
        table.assert_invariants();
    }

    #[test]
    fn two_lost_keepalives_do_not_quiet_a_link() {
        let mut table = LinkQualityTable::<u8>::new();
        for at in [0, 3_000, 6_200, 9_300] {
            keepalive(&mut table, at);
        }
        // One lost, then two: the sender's own gaps are below 5 s each.
        assert!(fast_link_is_heard(&mut table, 9_300 + 9_800));
        assert!(fast_link_is_heard(&mut table, 9_300 + 14_900));
    }

    /// Keep-alives only ever shorten the wait.
    #[test]
    fn slow_keepalives_do_not_extend_the_wait() {
        let mut table = LinkQualityTable::<u8>::new();
        keepalive(&mut table, 0);
        keepalive(&mut table, 60_000);
        assert!(fast_link_is_heard(&mut table, 60_000 + 96_000));
        assert!(!fast_link_is_heard(&mut table, 60_000 + 96_001));
    }

    /// Keep-alives can be switched off while the link works. That looks like a
    /// dead link until the next frame, and must not look like one again.
    #[test]
    fn keepalives_that_stop_on_a_working_link_quiet_it_once() {
        let mut table = LinkQualityTable::<u8>::new();
        for n in 0..=4 {
            keepalive(&mut table, n * 5_000);
        }
        assert!(fast_link_is_heard(&mut table, 50_000));
        assert!(!fast_link_is_heard(&mut table, 51_000));
        for ogm in 0..10 {
            let at = 52_000 + ogm * 32_000;
            table.update(Millis::from_millis(at), 5, 1, None);
            for later in [0, 10_000, 31_999] {
                assert!(
                    fast_link_is_heard(&mut table, at + later),
                    "quiet again {later} ms after OGM {ogm}"
                );
            }
        }
    }

    /// The silence of a link that died and came back is not a keep-alive gap.
    #[test]
    fn a_link_that_comes_back_relearns_its_keepalives() {
        let mut table = LinkQualityTable::<u8>::new();
        keepalive(&mut table, 0);
        keepalive(&mut table, 5_000);
        // Overdue, so the cadence is forgotten: the longer wait applies again.
        keepalive(&mut table, 65_000);
        assert!(fast_link_is_heard(&mut table, 65_000 + 96_000));

        let mut table = LinkQualityTable::<u8>::new();
        for at in [0, 5_000, 65_000, 67_000] {
            keepalive(&mut table, at);
        }
        assert!(fast_link_is_heard(&mut table, 67_000 + 12_000));
        assert!(!fast_link_is_heard(&mut table, 67_000 + 12_001));
    }

    /// One keep-alive has no gap, and two in the same millisecond have a gap
    /// that says nothing.
    #[test]
    fn without_a_keepalive_gap_the_ogm_wait_applies() {
        for keepalives in [&[1_000][..], &[1_000, 1_000]] {
            let mut table = LinkQualityTable::<u8>::new();
            for at in keepalives {
                keepalive(&mut table, *at);
            }
            assert!(fast_link_is_heard(&mut table, 97_000));
            assert!(!fast_link_is_heard(&mut table, 97_001));
        }
    }

    /// A gap can be so long that its row is never overdue, so the stamp is
    /// kept from wrapping here instead.
    #[test]
    fn a_day_old_keepalive_is_forgotten() {
        const DAY: u32 = 24 * 60 * 60;
        let mut table = LinkQualityTable::<u8>::new();
        table.update(secs(0), 5, 1, None);
        table.note_keepalive(secs(0), 5, 1);
        table.update(secs(DAY / 2), 5, 1, None);
        table.note_keepalive(secs(DAY / 2), 5, 1);
        assert_ne!(table.records()[0].keepalive_gap_ms, 0);

        let now = secs(DAY / 2 + DAY);
        table.update(now, 5, 1, None);
        table.expire_silent(now);
        assert_eq!(table.records().len(), 1, "the link itself is still heard");
        assert_eq!(table.records()[0].keepalive_gap_ms, 0);
    }

    /// Past 24.8 days a stamp would read as just heard, so a row is dropped
    /// long before that.
    #[test]
    fn a_row_silent_for_a_day_is_dropped() {
        const DAY: u32 = 24 * 60 * 60;
        let mut table = LinkQualityTable::<u8>::new();
        table.update(secs(0), 5, 0, Some(200));
        table.update(secs(DAY - 1), 5, 1, None);
        table.expire_silent(secs(DAY - 1));
        assert_eq!(table.records().len(), 2);
        table.expire_silent(secs(DAY));
        assert_eq!(table.records().len(), 1);
        assert_eq!(table.sample_count_for(5, 1), Some(1));
        table.assert_invariants();
    }

    // ── LinkQualityTable behaviour ────────────────────────────────────────

    #[test]
    fn empty_table_returns_none() {
        let table: LinkQualityTable<u8> = LinkQualityTable::new();
        assert_eq!(table.best_interface_for(1), None);
        table.assert_invariants();
    }

    #[test]
    fn single_update_then_lookup() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, Some(200));
        assert_eq!(table.best_interface_for(2), Some(0));
        assert_eq!(table.ewma_for(2, 0), Some(Some(200)));
        assert_eq!(table.sample_count_for(2, 0), Some(1));
        table.assert_invariants();
    }

    #[test]
    fn best_interface_picks_highest_quality_for_neighbor() {
        let mut table = LinkQualityTable::<u8>::new();
        // Three interfaces all carrying neighbor 5, varying qualities.
        table.update(Millis::ZERO, 5, 0, Some(100));
        table.update(Millis::ZERO, 5, 1, Some(250));
        table.update(Millis::ZERO, 5, 2, Some(50));
        assert_eq!(table.best_interface_for(5), Some(1));
        table.assert_invariants();
    }

    #[test]
    fn ewma_smooths_repeated_samples() {
        let mut table = LinkQualityTable::<u8>::new();
        // First sample inserts verbatim.
        table.update(Millis::ZERO, 2, 0, Some(0));
        assert_eq!(table.ewma_for(2, 0), Some(Some(0)));

        // Subsequent identical-value samples don't move the average.
        for _ in 0..10 {
            table.update(Millis::ZERO, 2, 0, Some(0));
        }
        assert_eq!(table.ewma_for(2, 0), Some(Some(0)));

        // A sudden high sample only moves the EWMA by a fraction of the
        // delta — alpha = 1/4, so 0 + (200 - 0)/4 = 50.
        table.update(Millis::ZERO, 2, 0, Some(200));
        assert_eq!(table.ewma_for(2, 0), Some(Some(50)));

        // Several more high samples should converge toward the new level.
        for _ in 0..20 {
            table.update(Millis::ZERO, 2, 0, Some(200));
        }
        let q = table.ewma_for(2, 0).flatten().unwrap();
        assert!(
            q > 195,
            "EWMA should converge toward 200 after sustained high samples, got {q}"
        );
        table.assert_invariants();
    }

    #[test]
    fn sample_count_increments_on_each_update() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 7, 1, Some(128));
        table.update(Millis::ZERO, 7, 1, Some(128));
        table.update(Millis::ZERO, 7, 1, Some(128));
        assert_eq!(table.sample_count_for(7, 1), Some(3));
    }

    #[test]
    fn different_neighbors_do_not_interfere() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, Some(200));
        table.update(Millis::ZERO, 3, 0, Some(50));
        // Neighbor 2 on iface 0 stays strong; neighbor 3 on iface 0 stays weak.
        assert_eq!(table.ewma_for(2, 0), Some(Some(200)));
        assert_eq!(table.ewma_for(3, 0), Some(Some(50)));
        assert_eq!(table.best_interface_for(2), Some(0));
        assert_eq!(table.best_interface_for(3), Some(0));
        table.assert_invariants();
    }

    #[test]
    fn lookup_for_unknown_neighbor_returns_none() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, Some(200));
        assert_eq!(table.best_interface_for(99), None);
    }

    // ── unmeasured links ──────────────────────────────────────────────────
    //
    // A metric-less transport (raw L2, UDP, Unix) reports no physical-layer
    // signal at all.  That is categorically different from a radio measuring
    // a genuinely terrible link, and the table must not conflate the two:
    // scoring "no data" as 0 made every wired neighbor read 0% on the
    // management API's link-quality view.

    #[test]
    fn unmeasured_sample_records_presence_without_quality() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, None);
        // The row exists — the neighbor *was* heard on this interface, and an
        // inspection API should still list it …
        assert_eq!(table.sample_count_for(2, 0), Some(1));
        assert_eq!(table.best_interface_for(2), Some(0));
        // … but it carries no quality, rather than a fabricated zero.
        assert_eq!(table.ewma_for(2, 0), Some(None));
        table.assert_invariants();
    }

    #[test]
    fn unmeasured_samples_never_synthesize_a_quality() {
        let mut table = LinkQualityTable::<u8>::new();
        for _ in 0..20 {
            table.update(Millis::ZERO, 2, 0, None);
        }
        assert_eq!(table.ewma_for(2, 0), Some(None));
        assert_eq!(table.sample_count_for(2, 0), Some(20));
        table.assert_invariants();
    }

    #[test]
    fn measured_sample_seeds_ewma_after_unmeasured_history() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, None);
        table.update(Millis::ZERO, 2, 0, None);
        // The first real measurement seeds the average verbatim; blending it
        // against an absent prior would drag it toward a value never observed.
        table.update(Millis::ZERO, 2, 0, Some(200));
        assert_eq!(table.ewma_for(2, 0), Some(Some(200)));
        assert_eq!(table.sample_count_for(2, 0), Some(3));
        table.assert_invariants();
    }

    #[test]
    fn unmeasured_sample_does_not_erase_a_measured_estimate() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, Some(200));
        // One metric-less frame on an otherwise-measured radio link must not
        // discard the estimate built from real samples.
        table.update(Millis::ZERO, 2, 0, None);
        assert_eq!(table.ewma_for(2, 0), Some(Some(200)));
        assert_eq!(table.sample_count_for(2, 0), Some(2));
        table.assert_invariants();
    }

    #[test]
    fn quality_for_is_none_on_an_unmeasured_link() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, None);
        // `quality_for` feeds the OGM TQ clamp.  An unmeasured link must yield
        // no clamp at all — clamping by a synthesized 0 would zero every TQ.
        assert_eq!(table.quality_for(2, 0), None);
    }

    #[test]
    fn best_interface_prefers_a_measured_link_over_an_unmeasured_one() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 5, 0, None);
        table.update(Millis::ZERO, 5, 1, Some(10));
        // Even a weak *measurement* beats no measurement: an unmeasurable
        // link must not win the egress decision on a fabricated score.
        assert_eq!(table.best_interface_for(5), Some(1));
        table.assert_invariants();
    }

    #[test]
    fn best_interface_still_resolves_when_every_link_is_unmeasured() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 5, 0, None);
        table.update(Millis::ZERO, 5, 1, None);
        // The all-wired host case: no link is measurable, but the neighbor is
        // still reachable and egress must resolve to *some* interface.
        assert!(table.best_interface_for(5).is_some());
        table.assert_invariants();
    }

    #[test]
    fn retain_live_drops_dead_neighbor() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 2, 0, Some(200));
        table.update(Millis::ZERO, 3, 0, Some(200));
        table.retain_live(|neighbor| neighbor == 2);
        assert_eq!(table.best_interface_for(2), Some(0));
        assert_eq!(table.best_interface_for(3), None);
        table.assert_invariants();
    }

    #[test]
    fn retain_live_drops_all_ifaces_of_dead_neighbor() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 5, 0, Some(200));
        table.update(Millis::ZERO, 5, 1, Some(150));
        table.update(Millis::ZERO, 5, 2, Some(100));
        table.retain_live(|neighbor| neighbor != 5);
        assert_eq!(table.quality_for(5, 0), None);
        assert_eq!(table.quality_for(5, 1), None);
        assert_eq!(table.quality_for(5, 2), None);
        table.assert_invariants();
    }

    #[test]
    fn retain_live_keeps_all_ifaces_of_live_neighbor() {
        let mut table = LinkQualityTable::<u8>::new();
        table.update(Millis::ZERO, 5, 0, Some(200));
        table.update(Millis::ZERO, 5, 1, Some(150));
        table.update(Millis::ZERO, 5, 2, Some(100));
        table.retain_live(|neighbor| neighbor == 5);
        assert_eq!(table.quality_for(5, 0), Some(200));
        assert_eq!(table.quality_for(5, 1), Some(150));
        assert_eq!(table.quality_for(5, 2), Some(100));
        table.assert_invariants();
    }

    #[test]
    fn retain_live_on_empty_is_noop() {
        let mut table = LinkQualityTable::<u8>::new();
        table.retain_live(|_| false);
        assert_eq!(table.best_interface_for(1), None);
        table.assert_invariants();
    }

    #[test]
    fn capacity_eviction_replaces_weakest_entry() {
        let mut table = LinkQualityTable::<u8>::new();
        // Fill the table with distinct neighbors, all with high quality
        // except one weak entry.
        for n in 0..(LINK_QUALITY_CAPACITY as u16) {
            let q = if n == 7 { 10 } else { 200 };
            table.update(Millis::ZERO, n as u8, 0, Some(q));
        }
        assert_eq!(table.entries.len(), LINK_QUALITY_CAPACITY);

        // Inserting one more entry should evict the weak (neighbor 7) row.
        table.update(Millis::ZERO, 200, 0, Some(180));
        assert_eq!(
            table.best_interface_for(7),
            None,
            "weakest entry should have been evicted"
        );
        assert_eq!(table.best_interface_for(200), Some(0));
        assert_eq!(table.entries.len(), LINK_QUALITY_CAPACITY);
        table.assert_invariants();
    }

    /// Neighbours `0..LINK_QUALITY_CAPACITY` each heard on the slow link, except
    /// where `row` says otherwise, then one more arrives.
    fn evicted(row: impl Fn(u8) -> (Millis, usize, Option<u8>), now: Millis) -> Vec<u8> {
        let mut table = LinkQualityTable::<u8>::new();
        let filled = 0..LINK_QUALITY_CAPACITY as u8;
        for n in filled.clone() {
            let (heard, iface, quality) = row(n);
            table.observe(heard, n, iface, quality, slow_then_fast);
        }
        assert!(table.observe(now, 200, 0, Some(1), slow_then_fast));
        table.assert_invariants();
        assert!(table.records().iter().any(|e| e.neighbor == 200));
        filled
            .filter(|n| !table.records().iter().any(|e| e.neighbor == *n))
            .collect()
    }

    #[test]
    fn capacity_eviction_keeps_a_link_that_measures_no_signal() {
        let row = |n| match n {
            0 => (secs(1), 1, None),
            7 => (secs(1), 0, Some(40)),
            _ => (secs(1), 0, Some(200)),
        };
        assert_eq!(evicted(row, secs(1)), [7]);
    }

    /// A link that went quiet goes first, however good it was.
    #[test]
    fn capacity_eviction_takes_a_quiet_link_first() {
        let row = |n| match n {
            0 => (secs(0), 1, Some(255)),
            _ => (secs(40), 0, Some(10)),
        };
        assert_eq!(evicted(row, secs(40)), [0]);
    }

    /// Equal links go by silence, so a table of wired neighbours does not
    /// always sacrifice the same one.
    #[test]
    fn capacity_eviction_among_equals_takes_the_longest_silent() {
        let row = |n| (secs(if n == 9 { 1 } else { 2 }), 1, None);
        assert_eq!(evicted(row, secs(3)), [9]);
    }

    // ── normalize_quality curve ───────────────────────────────────────────

    #[test]
    fn normalize_uses_explicit_quality_when_set() {
        let metrics = LinkMetrics {
            rssi_dbm: Some(-30),
            snr_db: Some(20),
            quality: Some(42),
        };
        assert_eq!(normalize_quality(&metrics), Some(42));
    }

    #[test]
    fn normalize_floors_at_zero_for_very_weak_signal() {
        let metrics = LinkMetrics {
            rssi_dbm: Some(-130),
            snr_db: Some(-20),
            quality: None,
        };
        // A measured-but-terrible link is a real 0 — distinct from `None`.
        assert_eq!(normalize_quality(&metrics), Some(0));
    }

    #[test]
    fn normalize_saturates_at_255_for_very_strong_signal() {
        let metrics = LinkMetrics {
            rssi_dbm: Some(-30),
            snr_db: Some(20),
            quality: None,
        };
        assert_eq!(normalize_quality(&metrics), Some(255));
    }

    #[test]
    fn normalize_scores_a_partial_measurement() {
        // Only SNR available: still a measurement, so the curve applies with
        // RSSI at its worst-credible default rather than reporting "no data".
        let metrics = LinkMetrics {
            rssi_dbm: None,
            snr_db: Some(10),
            quality: None,
        };
        assert_eq!(normalize_quality(&metrics), Some(30));
    }

    #[test]
    fn normalize_orders_typical_lora_strong_above_weak() {
        let weak = LinkMetrics {
            rssi_dbm: Some(-115),
            snr_db: Some(-5),
            quality: None,
        };
        let strong = LinkMetrics {
            rssi_dbm: Some(-60),
            snr_db: Some(10),
            quality: None,
        };
        assert!(
            normalize_quality(&strong) > normalize_quality(&weak),
            "strong link should score higher than weak"
        );
    }

    #[test]
    fn normalize_reports_no_measurement_when_every_field_is_absent() {
        // No metrics at all → `None`, not a fabricated 0.  This is what a
        // metric-less transport (raw L2, UDP, Unix) reports on every frame;
        // scoring it 0 would both misreport the link as dead-quality and
        // wrongly clamp the OGM TQ through it.
        let blank = LinkMetrics::default();
        assert_eq!(normalize_quality(&blank), None);
    }
}
