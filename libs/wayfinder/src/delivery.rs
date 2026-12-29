//! The two delivery ledgers of design 46: what a source knows about its own
//! unicast traffic, and what a destination owes the sources that send to it.
//!
//! - [`SourceLedger`] numbers each frame this node originates, remembers which
//!   first hop carried it, and judges it once: received if a [`Report`] says
//!   so, lost if a report denies it or none covers it in time.
//! - [`ReceiverLedger`] records which numbered frames arrived from each source
//!   and says when a report is due.
//!
//! Both are plain state: they build no frame, check no tag and hold no key.
//! **The caller verifies before it calls.** On an authenticated mesh, only a
//! frame whose end-to-end tag verified may reach [`ReceiverLedger::count`],
//! and only a verified report may reach [`SourceLedger::apply_report`]. That
//! is what lets the ledgers trust what they are given (design 46 §3.3).
//!
//! A capacity of 0 is a valid ledger that tracks nothing, which is what a
//! relay with no traffic of its own is built with.

use core::time::Duration;
use heapless::Vec;
use interfaces::frame::Mac;
use interfaces::time::Millis;

/// Counted frames after which a destination reports without waiting for its
/// report period.
const REPORT_EVERY_FRAMES: u8 = 16;
/// Shortest report period, in milliseconds.
const REPORT_MIN_MS: u32 = 2_000;
/// Longest report period, in milliseconds. Also how long a receiver row lives
/// once its source has stopped sending anything new.
const REPORT_MAX_MS: u32 = 120_000;
/// The report period, in gaps between frames.
const PERIOD_GAPS: u32 = 4;
/// Report periods a source waits before it judges a silence as loss. Reports
/// are lost like any frame, so one or two missing in a row say nothing about
/// the data.
const TIMEOUT_PERIODS: u32 = 4;
/// Allowance for a report's trip back, on top of [`TIMEOUT_PERIODS`].
const RTT_MARGIN_MS: u32 = 1_000;
/// Frames per timeout group: they share one send time, their last.
const GROUP: u32 = 8;
/// Frames a source keeps unjudged, and the frames one report covers.
const RING: u32 = 64;
/// Timeout groups in the ring.
const GROUPS: usize = (RING / GROUP) as usize;
/// First hops one destination row tells apart.
const FIRST_HOPS: usize = 4;
/// Verdicts folded into the ratio at a time.
const MIN_JUDGED: u8 = 8;
/// Time in which an old verdict loses half its weight, in milliseconds.
const RATIO_HALF_LIFE_MS: u32 = 60_000;
/// The alarm is raised at this share lost or more: a ratio below 0.5. The first
/// window alone cannot reach it, so it takes at least two.
const ALARM_LOST: u8 = 128;
/// It is cleared at this share lost or less: a ratio above 0.7.
const ALARM_CLEAR_LOST: u8 = 76;
/// The oldest a kept stamp is allowed to look, in milliseconds: one day.
///
/// [`Millis`] orders two stamps only while they are less than 24.8 days apart,
/// and reads anything older as "just now". Nothing here tells a day from a
/// month, so [`SourceLedger::poll`] holds old stamps at this age instead.
const STAMP_MAX_AGE_MS: u32 = 86_400_000;

/// The report period for frames arriving `gap_ms` apart: four gaps, held
/// between 2 s and 120 s. An unknown gap reads as the floor.
fn report_period_ms(gap_ms: Option<u32>) -> u32 {
    gap_ms
        .unwrap_or(0)
        .saturating_mul(PERIOD_GAPS)
        .clamp(REPORT_MIN_MS, REPORT_MAX_MS)
}

/// Keep `stamp` from growing older than [`STAMP_MAX_AGE_MS`].
fn hold_age(stamp: &mut Millis, now: Millis) {
    if now.elapsed_since(*stamp) > STAMP_MAX_AGE_MS {
        *stamp = Millis::from_millis(now.raw().wrapping_sub(STAMP_MAX_AGE_MS));
    }
}

/// Fold a new gap into its moving average, with a weight of 1/8.
fn fold_gap(average: Option<u32>, sample: u32) -> u32 {
    let Some(average) = average else {
        return sample;
    };
    let (average, sample) = (i64::from(average), i64::from(sample));
    // Between the two inputs, so it fits back into a `u32`.
    (average + (sample - average) / 8) as u32
}

/// `lost` after `elapsed_ms` of nothing judged: halved every
/// [`RATIO_HALF_LIFE_MS`].
///
/// Integer only, since the core also runs where there is no FPU. Within one
/// half-life, 2^-r is approximated by 1 - 0.6726r + 0.1726r², which is exact at
/// both ends and off by less than 0.2% between them.
fn decay(lost: u8, elapsed_ms: u32) -> u8 {
    let halvings = elapsed_ms / RATIO_HALF_LIFE_MS;
    if halvings >= u8::BITS {
        return 0;
    }
    let r = (u64::from(elapsed_ms % RATIO_HALF_LIFE_MS) << 16) / u64::from(RATIO_HALF_LIFE_MS);
    let factor = 65_536 - ((44_080 * r) >> 16) + ((11_312 * ((r * r) >> 16)) >> 16);
    ((u64::from(lost) * factor) >> (16 + halvings)) as u8
}

/// What a destination tells a source: which of its frames arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// The source's boot epoch that `highest` belongs to.
    pub epoch: u32,
    /// The highest seqno the destination has counted in that epoch.
    pub highest: u32,
    /// Bit *i* is set if seqno `highest - i` arrived.
    pub bitmap: u64,
}

/// The number a tracked frame carries. A source never uses the same pair
/// twice, across reboots included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// The source's boot epoch.
    pub epoch: u32,
    /// The frame's place in the stream to its destination.
    pub seqno: u32,
}

/// The boot epoch was already set. It is fixed for the life of the router,
/// because moving it could reuse a [`Stamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochAlreadySet;

/// Why a source ignored a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportRefused {
    /// It names another boot of this node, so it is a replay from before a
    /// restart.
    WrongEpoch,
    /// It claims a frame this node has not sent.
    AheadOfSource,
    /// This node is not tracking traffic to the reporter.
    NoRow,
}

/// Why a destination did not count a tracked frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uncounted {
    /// It is from an earlier boot of its source than the one being counted.
    OlderEpoch,
    /// Every row belongs to a source that is still sending.
    NoFreeRow,
}

/// What a source knows about its frames to one destination through one first
/// hop.
///
/// "Not delivered" means the data *or the report about it* did not arrive. It
/// does not say that `first_hop` dropped anything (design 46 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstHopDelivery {
    /// Where the frames were going.
    pub dest: Mac,
    /// The neighbour they were handed to.
    pub first_hop: Mac,
    /// The seqno at which these counts started. The counts below restart at
    /// zero whenever it changes.
    pub first_seqno: u32,
    /// Frames sent.
    pub sent: u32,
    /// Frames the destination confirmed, including those a late report
    /// confirmed after they had been judged lost.
    pub delivered: u32,
    /// Frames judged so far, received or lost. Stops at its maximum.
    pub judged: u16,
    /// Share of recent frames received, as 0..=255 for 0..=1. `None` until
    /// enough have been judged; drifts back towards 255 while nothing is.
    pub ratio: Option<u8>,
    /// How long ago `ratio` last took in new frames. `None` when it has not.
    pub ratio_age: Option<Duration>,
}

/// A change in what a source should say about one of its first hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopAlarm {
    /// Less than half of what recently went to `dest` through `first_hop` was
    /// confirmed. Told again after each further window that leaves it so.
    Failing {
        /// Where the frames were going.
        dest: Mac,
        /// The neighbour they were handed to.
        first_hop: Mac,
        /// Share confirmed, as 0..=255 for 0..=1.
        ratio: u8,
    },
    /// What goes to `dest` through `first_hop` is not failing any more, or this
    /// node can no longer tell.
    Cleared {
        /// Where the frames were going.
        dest: Mac,
        /// The neighbour they were handed to.
        first_hop: Mac,
    },
    /// Nothing sent through `first_hop` is failing any more, to any destination.
    Recovered {
        /// The neighbour it was about.
        first_hop: Mac,
    },
}

/// Where a slot stands between its verdicts and what was told about them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlarmState {
    /// Nothing is wrong, and nothing is owed.
    Quiet,
    /// A window has left the ratio below [`ALARM_LOST`], and nobody was told.
    Due,
    /// Told, and not yet recovered.
    Raised,
}

/// What a destination has received from one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceReceipts {
    /// The source.
    pub orig: Mac,
    /// The source's boot epoch being counted.
    pub epoch: u32,
    /// The seqno at which `received` started. Together with `epoch` it shows
    /// when the count restarted.
    pub first_seqno: u32,
    /// Distinct frames counted.
    pub received: u32,
}

/// The first hop a slot of a [`SourceRow`] stands for, and its verdicts.
#[derive(Debug)]
struct Slot {
    first_hop: Mac,
    first_seqno: u32,
    last_sent: Millis,
    sent: u32,
    delivered: u32,
    judged: u16,
    /// Share lost, 0..=255: the complement of the public ratio, so that the
    /// decay towards "unknown" is a decay towards zero.
    lost: u8,
    window_judged: u8,
    window_lost: u8,
    alarm: AlarmState,
    /// When the ratio last took in a window. `None` until it first has.
    last_fold: Option<Millis>,
}

impl Slot {
    fn new(now: Millis, first_hop: Mac, first_seqno: u32) -> Self {
        Self {
            first_hop,
            first_seqno,
            last_sent: now,
            sent: 0,
            delivered: 0,
            judged: 0,
            lost: 0,
            window_judged: 0,
            window_lost: 0,
            alarm: AlarmState::Quiet,
            last_fold: None,
        }
    }

    /// Share lost as of `now`, decayed since the last fold.
    fn lost_at(&self, now: Millis) -> u8 {
        self.last_fold
            .map_or(0, |last| decay(self.lost, now.elapsed_since(last)))
    }

    fn judge(&mut self, now: Millis, received: bool) {
        self.judged = self.judged.saturating_add(1);
        self.delivered += u32::from(received);
        self.window_judged += 1;
        self.window_lost += u8::from(!received);
        if self.window_judged < MIN_JUDGED {
            return;
        }
        let window = u16::from(self.window_lost) * 255 / u16::from(MIN_JUDGED);
        // The mean of two values of at most 255.
        self.lost = ((u16::from(self.lost_at(now)) + window) / 2) as u8;
        self.last_fold = Some(now);
        if self.lost >= ALARM_LOST {
            self.alarm = AlarmState::Due;
        }
        self.window_judged = 0;
        self.window_lost = 0;
    }
}

/// One destination this node sends to.
#[derive(Debug)]
struct SourceRow {
    dest: Mac,
    /// The row's first seqno. A report may name earlier ones, sent before the
    /// row was evicted and made again; they are not this row's to judge.
    first_seqno: u32,
    next_seqno: u32,
    last_sent: Millis,
    gap_ms: Option<u32>,
    /// Frames to `dest` sent untracked since the row was made, because they
    /// left on a link that does not track.
    untracked: u32,
    slots: Vec<Slot, FIRST_HOPS>,
    /// Which slot carried each seqno of the ring, as two bit planes. Bit
    /// `seqno % 64` in all of these.
    slot_bits: [u64; 2],
    /// Seqnos with a verdict. Positions never sent count as judged.
    judged: u64,
    /// Seqnos whose arrival is already in a slot's `delivered`, or no longer
    /// belongs to any slot.
    settled: u64,
    /// When the last seqno of each timeout group was sent.
    group_last: [Millis; GROUPS],
}

impl SourceRow {
    fn new(now: Millis, dest: Mac, first_seqno: u32) -> Self {
        Self {
            dest,
            first_seqno,
            next_seqno: first_seqno,
            last_sent: now,
            gap_ms: None,
            untracked: 0,
            slots: Vec::new(),
            slot_bits: [0; 2],
            judged: u64::MAX,
            settled: u64::MAX,
            group_last: [now; GROUPS],
        }
    }

    fn timeout_ms(&self) -> u32 {
        TIMEOUT_PERIODS * report_period_ms(self.gap_ms) + RTT_MARGIN_MS
    }

    /// The seqnos of the ring that slot `slot` carried.
    fn carried_by(&self, slot: usize) -> u64 {
        let plane = |i: usize| {
            if slot >> i & 1 == 1 {
                self.slot_bits[i]
            } else {
                !self.slot_bits[i]
            }
        };
        plane(0) & plane(1)
    }

    fn slot_at(&mut self, position: u32) -> Option<&mut Slot> {
        let slot = (self.slot_bits[0] >> position & 1) | (self.slot_bits[1] >> position & 1) << 1;
        self.slots.get_mut(slot as usize)
    }

    /// The slot for `first_hop`, taking the least recently used one if none
    /// stands for it yet and all are in use.
    fn slot_for(&mut self, now: Millis, first_hop: Mac) -> usize {
        if let Some(i) = self.slots.iter().position(|s| s.first_hop == first_hop) {
            return i;
        }
        let fresh = Slot::new(now, first_hop, self.next_seqno);
        let Err(fresh) = self.slots.push(fresh) else {
            return self.slots.len() - 1;
        };
        let oldest = (0..self.slots.len())
            .max_by_key(|&i| now.elapsed_since(self.slots[i].last_sent))
            .unwrap_or(0);
        // What the old first hop still had pending must not be charged to the
        // one that takes its slot.
        let carried = self.carried_by(oldest);
        self.judged |= carried;
        self.settled |= carried;
        self.slots[oldest] = fresh;
        oldest
    }

    fn send(&mut self, now: Millis, first_hop: Mac) -> u32 {
        let seqno = self.next_seqno;
        let position = seqno % RING;
        // The seqno sent 64 ago leaves the ring. No report can cover it now.
        self.judge(now, position, false);

        if seqno != self.first_seqno {
            let gap = now.elapsed_since(self.last_sent);
            self.gap_ms = Some(fold_gap(self.gap_ms, gap));
        }
        let slot = self.slot_for(now, first_hop);
        self.slots[slot].sent = self.slots[slot].sent.saturating_add(1);
        self.slots[slot].last_sent = now;

        let bit = 1u64 << position;
        for (i, plane) in self.slot_bits.iter_mut().enumerate() {
            *plane = *plane & !bit | ((slot as u64 >> i & 1) << position);
        }
        self.judged &= !bit;
        self.settled &= !bit;
        self.group_last[(position / GROUP) as usize] = now;
        self.last_sent = now;
        self.next_seqno += 1;
        seqno
    }

    /// Give the seqno at `position` its verdict, unless it has one. A seqno
    /// already judged lost can still be confirmed, which corrects the running
    /// total and leaves the ratio as it was.
    fn judge(&mut self, now: Millis, position: u32, received: bool) {
        let bit = 1u64 << position;
        let judged = self.judged & bit != 0;
        let settled = self.settled & bit != 0;
        self.judged |= bit;
        if received {
            self.settled |= bit;
        }
        let Some(slot) = self.slot_at(position) else {
            return;
        };
        if !judged {
            slot.judge(now, received);
        } else if received && !settled {
            slot.delivered += 1;
        }
    }

    /// Take back `seqno`, which was never sent. Returns whether it was still
    /// waiting for a verdict.
    fn void(&mut self, seqno: u32) -> bool {
        if seqno < self.first_seqno || seqno >= self.next_seqno || self.next_seqno - seqno > RING {
            return false;
        }
        let position = seqno % RING;
        let bit = 1u64 << position;
        if self.judged & bit != 0 {
            return false;
        }
        self.judged |= bit;
        self.settled |= bit;
        if let Some(slot) = self.slot_at(position) {
            slot.sent = slot.sent.saturating_sub(1);
        }
        true
    }

    /// Judge what `report` covers, oldest first: the ratio weighs the newest
    /// window most, so the order of the frames has to be the order of the
    /// verdicts.
    fn apply(&mut self, now: Millis, report: Report) {
        for i in (0..RING).rev() {
            let Some(seqno) = report.highest.checked_sub(i) else {
                continue;
            };
            if seqno < self.first_seqno || self.next_seqno - seqno > RING {
                continue;
            }
            self.judge(now, seqno % RING, report.bitmap >> i & 1 == 1);
        }
    }

    /// The unjudged seqnos of one timeout group.
    fn pending(&self, group: usize) -> u64 {
        !self.judged & (0xff << (group as u32 * GROUP))
    }

    /// Judge every group whose timeout has passed.
    fn expire(&mut self, now: Millis) {
        let timeout = self.timeout_ms();
        for group in 0..GROUPS {
            let mut pending = self.pending(group);
            if now.elapsed_since(self.group_last[group]) < timeout {
                continue;
            }
            while pending != 0 {
                self.judge(now, pending.trailing_zeros(), false);
                pending &= pending - 1;
            }
        }
    }

    /// Keep every stamp that outlives its group's timeout from growing too old
    /// to compare.
    fn hold_ages(&mut self, now: Millis) {
        hold_age(&mut self.last_sent, now);
        for slot in &mut self.slots {
            hold_age(&mut slot.last_sent, now);
            if let Some(last_fold) = &mut slot.last_fold {
                hold_age(last_fold, now);
            }
        }
    }

    /// Milliseconds until the next group times out.
    fn next_timeout_ms(&self, now: Millis) -> Option<u32> {
        (0..GROUPS)
            .filter(|&group| self.pending(group) != 0)
            .map(|group| {
                self.timeout_ms()
                    .saturating_sub(now.elapsed_since(self.group_last[group]))
            })
            .min()
    }
}

/// A source's side: every destination it is sending tracked frames to, up to
/// `DESTS` of them, the least recently used making way.
///
/// Tracks nothing until [`set_boot_epoch`](Self::set_boot_epoch) is called.
#[derive(Debug)]
pub struct SourceLedger<const DESTS: usize> {
    boot_epoch: Option<u32>,
    /// Above every seqno used by a row that is gone. New rows start here, so
    /// no `(epoch, seqno)` is ever used twice for one destination.
    /// [`u32::MAX`] is never used, and means the seqnos have run out.
    seqno_floor: u32,
    rows: Vec<SourceRow, DESTS>,
    /// Destinations and first hops told as failing and not yet as cleared. Kept
    /// apart from the rows, so that one that goes away still has its alarm taken
    /// down. Room for every slot of every row.
    told: [Vec<(Mac, Mac), FIRST_HOPS>; DESTS],
}

impl<const DESTS: usize> Default for SourceLedger<DESTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const DESTS: usize> SourceLedger<DESTS> {
    /// An empty ledger with no boot epoch.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            boot_epoch: None,
            seqno_floor: 0,
            rows: Vec::new(),
            told: [const { Vec::new() }; DESTS],
        }
    }

    /// Give this boot its epoch, which starts the tracking.
    ///
    /// `epoch` must be above every epoch this identity has used before, and
    /// already be stored durably: a reused epoch lets old frames and reports
    /// be replayed.
    ///
    /// # Errors
    ///
    /// [`EpochAlreadySet`] on a second call, which changes nothing.
    pub fn set_boot_epoch(&mut self, epoch: u32) -> Result<(), EpochAlreadySet> {
        if self.boot_epoch.is_some() {
            return Err(EpochAlreadySet);
        }
        self.boot_epoch = Some(epoch);
        Ok(())
    }

    /// This boot's epoch, if one was set.
    #[must_use]
    pub const fn boot_epoch(&self) -> Option<u32> {
        self.boot_epoch
    }

    /// Whether some destination has used up its seqnos. Traffic to it goes
    /// untracked until the node restarts.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.seqno_floor == u32::MAX || self.rows.iter().any(|row| row.next_seqno == u32::MAX)
    }

    /// Destinations being tracked, out of `DESTS`.
    #[must_use]
    pub fn occupancy(&self) -> usize {
        self.rows.len()
    }

    /// Number a frame that is about to be sent to `dest` through `first_hop`.
    ///
    /// Call it only for a frame that will be sent: one that is not will be
    /// judged lost. `None` means the frame must go untracked, because there is
    /// no boot epoch, no capacity, or no seqno left.
    #[must_use = "a stamped frame that is not sent is judged lost"]
    pub fn stamp(&mut self, now: Duration, dest: Mac, first_hop: Mac) -> Option<Stamp> {
        if DESTS == 0 {
            return None;
        }
        let epoch = self.boot_epoch?;
        let now = Millis::from_duration(now);
        let row = match self.rows.iter().position(|row| row.dest == dest) {
            Some(i) => &mut self.rows[i],
            None => self.new_row(now, dest)?,
        };
        if row.next_seqno == u32::MAX {
            return None;
        }
        let seqno = row.send(now, first_hop);
        Some(Stamp { epoch, seqno })
    }

    fn new_row(&mut self, now: Millis, dest: Mac) -> Option<&mut SourceRow> {
        if self.rows.is_full() {
            let oldest =
                (0..self.rows.len()).max_by_key(|&i| now.elapsed_since(self.rows[i].last_sent))?;
            let floor = self.seqno_floor.max(self.rows[oldest].next_seqno);
            if floor == u32::MAX {
                return None;
            }
            self.rows.swap_remove(oldest);
            self.seqno_floor = floor;
        }
        if self.seqno_floor == u32::MAX {
            return None;
        }
        self.rows
            .push(SourceRow::new(now, dest, self.seqno_floor))
            .ok()?;
        self.rows.last_mut()
    }

    /// Judge the frames that `report`, sent by `dest`, covers. On an
    /// authenticated mesh, only pass a report whose tag verified.
    ///
    /// Each frame is judged once, so a replayed report changes nothing.
    ///
    /// # Errors
    ///
    /// [`ReportRefused`] for a report that cannot be about this node's
    /// traffic, which changes nothing.
    pub fn apply_report(
        &mut self,
        now: Duration,
        dest: Mac,
        report: Report,
    ) -> Result<(), ReportRefused> {
        if DESTS == 0 {
            return Err(ReportRefused::NoRow);
        }
        if self.boot_epoch != Some(report.epoch) {
            return Err(ReportRefused::WrongEpoch);
        }
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.dest == dest)
            .ok_or(ReportRefused::NoRow)?;
        if report.highest >= row.next_seqno {
            return Err(ReportRefused::AheadOfSource);
        }
        row.apply(Millis::from_duration(now), report);
        Ok(())
    }

    /// Take back a frame that was stamped and then not sent, because its own
    /// link could not carry it. It gets no verdict, so it is not charged to a
    /// first hop that never saw it.
    ///
    /// Returns whether `stamp` was a frame still waiting for its verdict.
    /// Anything else changes nothing.
    pub fn void(&mut self, dest: Mac, stamp: Stamp) -> bool {
        self.boot_epoch == Some(stamp.epoch)
            && self
                .rows
                .iter_mut()
                .find(|row| row.dest == dest)
                .is_some_and(|row| row.void(stamp.seqno))
    }

    /// Count a frame sent to `dest` untracked because of the link it left on.
    /// Only for a destination that already has a row: this shows a flow that
    /// left its tracked links, and a flow never tracked has nothing to show.
    pub fn count_untracked(&mut self, dest: Mac) {
        if let Some(row) = self.rows.iter_mut().find(|row| row.dest == dest) {
            row.untracked = row.untracked.saturating_add(1);
        }
    }

    /// Per tracked destination, the frames that went to it untracked since its
    /// row was made.
    pub fn untracked(&self) -> impl Iterator<Item = (Mac, u32)> + '_ {
        self.rows.iter().map(|row| (row.dest, row.untracked))
    }

    /// Hand `tell` every alarm change since the last call.
    ///
    /// A first hop is cleared for a destination when data to it is not failing
    /// any more, and recovers when nothing through it is. That includes a row
    /// that was evicted or cleared: this node can no longer measure that
    /// condition, so it stops claiming it.
    pub fn take_alarms(&mut self, now: Duration, mut tell: impl FnMut(HopAlarm)) {
        let now = Millis::from_duration(now);
        for slot in self.rows.iter_mut().flat_map(|row| &mut row.slots) {
            if slot.alarm == AlarmState::Raised && slot.lost_at(now) <= ALARM_CLEAR_LOST {
                slot.alarm = AlarmState::Quiet;
            }
        }
        // Before anything is added, so that there is always room.
        for i in 0..DESTS {
            for j in (0..self.told[i].len()).rev() {
                let (dest, first_hop) = self.told[i][j];
                if self.is_failing(Some(dest), first_hop) {
                    continue;
                }
                self.told[i].swap_remove(j);
                tell(HopAlarm::Cleared { dest, first_hop });
                let mut told = self.told.iter().flatten();
                if !self.is_failing(None, first_hop) && told.all(|(_, hop)| *hop != first_hop) {
                    tell(HopAlarm::Recovered { first_hop });
                }
            }
        }
        for row in &mut self.rows {
            for slot in &mut row.slots {
                if slot.alarm != AlarmState::Due {
                    continue;
                }
                slot.alarm = AlarmState::Raised;
                let (dest, first_hop) = (row.dest, slot.first_hop);
                tell(HopAlarm::Failing {
                    dest,
                    first_hop,
                    ratio: u8::MAX - slot.lost_at(now),
                });
                let mut told = self.told.iter().flatten();
                if told.all(|told| *told != (dest, first_hop))
                    && let Some(room) = self.told.iter_mut().find(|told| !told.is_full())
                {
                    let _ = room.push((dest, first_hop));
                }
            }
        }
    }

    /// The first hops [`take_alarms`](Self::take_alarms) last told as failing for
    /// data to `dest`.
    pub fn failing_hops(&self, dest: Mac) -> impl Iterator<Item = Mac> + '_ {
        let told = self.told.iter().flatten();
        told.filter(move |(d, _)| *d == dest).map(|(_, hop)| *hop)
    }

    /// Whether data through `first_hop` is failing, to `dest` or with `None` to
    /// any destination.
    fn is_failing(&self, dest: Option<Mac>, first_hop: Mac) -> bool {
        self.rows
            .iter()
            .filter(|row| dest.is_none_or(|dest| row.dest == dest))
            .flat_map(|row| &row.slots)
            .any(|slot| slot.first_hop == first_hop && slot.alarm != AlarmState::Quiet)
    }

    /// Judge as lost every frame whose report is overdue.
    ///
    /// Call it at least once a day even with no
    /// [`next_deadline`](Self::next_deadline), which a node's own OGM schedule
    /// does many times over: it also keeps old stamps comparable.
    pub fn poll(&mut self, now: Duration) {
        let now = Millis::from_duration(now);
        for row in &mut self.rows {
            row.expire(now);
            row.hold_ages(now);
        }
    }

    /// How long from `now` until [`poll`](Self::poll) next has something to
    /// judge. `None` while nothing is waiting.
    #[must_use]
    pub fn next_deadline(&self, now: Duration) -> Option<Duration> {
        let now = Millis::from_duration(now);
        self.rows
            .iter()
            .filter_map(|row| row.next_timeout_ms(now))
            .min()
            .map(|ms| Duration::from_millis(ms.into()))
    }

    /// Forget every destination, for when the mesh's trust anchor changes.
    /// Keeps the boot epoch, and later rows still reuse no seqno.
    pub fn clear(&mut self) {
        for row in &self.rows {
            self.seqno_floor = self.seqno_floor.max(row.next_seqno);
        }
        self.rows.clear();
    }

    /// What is known per destination and first hop, as of `now`.
    pub fn first_hops(&self, now: Duration) -> impl Iterator<Item = FirstHopDelivery> + '_ {
        let now = Millis::from_duration(now);
        self.rows.iter().flat_map(move |row| {
            row.slots.iter().map(move |slot| FirstHopDelivery {
                dest: row.dest,
                first_hop: slot.first_hop,
                first_seqno: slot.first_seqno,
                sent: slot.sent,
                delivered: slot.delivered,
                judged: slot.judged,
                ratio: slot.last_fold.map(|_| u8::MAX - slot.lost_at(now)),
                ratio_age: slot
                    .last_fold
                    .map(|last| Duration::from_millis(now.elapsed_since(last).into())),
            })
        })
    }

    #[cfg(test)]
    fn assert_invariants(&self) {
        for row in &self.rows {
            assert_eq!(row.settled & !row.judged, 0, "settled but not judged");
            assert!(row.first_seqno <= row.next_seqno);
            for (i, slot) in row.slots.iter().enumerate() {
                let pending = (!row.judged & row.carried_by(i)).count_ones();
                assert_eq!(
                    slot.sent,
                    u32::from(slot.judged) + pending,
                    "every frame is judged once or pending"
                );
                assert!(slot.delivered <= u32::from(slot.judged));
            }
        }
    }
}

/// One source this node receives tracked frames from.
#[derive(Debug)]
struct ReceiverRow {
    orig: Mac,
    epoch: u32,
    first_seqno: u32,
    highest: u32,
    bitmap: u64,
    received: u32,
    /// Frames counted since the last report.
    unreported: u8,
    /// When the oldest of those arrived.
    first_unreported: Millis,
    /// When `highest` last moved. A replayed frame cannot move it, so only a
    /// live source keeps its row.
    last_advanced: Millis,
    gap_ms: Option<u32>,
}

impl ReceiverRow {
    fn new(now: Millis, orig: Mac, epoch: u32, seqno: u32) -> Self {
        Self {
            orig,
            epoch,
            first_seqno: seqno,
            highest: seqno,
            bitmap: 1,
            received: 1,
            unreported: 1,
            first_unreported: now,
            last_advanced: now,
            gap_ms: None,
        }
    }

    /// Count a frame of the row's own epoch.
    fn count(&mut self, now: Millis, seqno: u32) {
        if seqno > self.highest {
            let ahead = seqno - self.highest;
            self.bitmap = self.bitmap.checked_shl(ahead).unwrap_or(0) | 1;
            self.highest = seqno;
            self.gap_ms = Some(fold_gap(self.gap_ms, now.elapsed_since(self.last_advanced)));
            self.last_advanced = now;
        } else {
            let behind = self.highest - seqno;
            if behind >= RING || self.bitmap >> behind & 1 == 1 {
                return;
            }
            self.bitmap |= 1 << behind;
        }
        if self.unreported == 0 {
            self.first_unreported = now;
        }
        self.unreported = self.unreported.saturating_add(1);
        self.received = self.received.saturating_add(1);
    }

    /// Milliseconds until a report is due. `None` with nothing to report.
    fn report_due_ms(&self, now: Millis) -> Option<u32> {
        match self.unreported {
            0 => None,
            REPORT_EVERY_FRAMES.. => Some(0),
            _ => Some(
                report_period_ms(self.gap_ms)
                    .saturating_sub(now.elapsed_since(self.first_unreported)),
            ),
        }
    }

    /// Milliseconds until the row is released, its source having gone quiet.
    /// `None` while it still owes a report.
    fn release_due_ms(&self, now: Millis) -> Option<u32> {
        (self.unreported == 0)
            .then(|| REPORT_MAX_MS.saturating_sub(now.elapsed_since(self.last_advanced)))
    }

    /// Whether a newcomer may take this row: its source has sent nothing new
    /// for a report period.
    fn is_evictable(&self, now: Millis) -> bool {
        now.elapsed_since(self.last_advanced) > report_period_ms(self.gap_ms)
    }
}

/// A destination's side: every source it is receiving tracked frames from, up
/// to `SOURCES` of them. A source that is still sending cannot be displaced.
#[derive(Debug)]
pub struct ReceiverLedger<const SOURCES: usize> {
    rows: Vec<ReceiverRow, SOURCES>,
    released_idle: u32,
}

impl<const SOURCES: usize> Default for ReceiverLedger<SOURCES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SOURCES: usize> ReceiverLedger<SOURCES> {
    /// An empty ledger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rows: Vec::new(),
            released_idle: 0,
        }
    }

    /// How many rows have been released because their source went quiet.
    #[must_use]
    pub fn released_idle(&self) -> u32 {
        self.released_idle
    }

    /// Sources being counted, out of `SOURCES`.
    #[must_use]
    pub fn occupancy(&self) -> usize {
        self.rows.len()
    }

    /// Record that the frame `(epoch, seqno)` from `orig` arrived. On an
    /// authenticated mesh, only pass a frame whose tag verified.
    ///
    /// A duplicate, or a frame too far behind the newest to be reported, is
    /// accepted and changes nothing.
    ///
    /// # Errors
    ///
    /// [`Uncounted`] if the frame could not be recorded. Its source will judge
    /// it lost.
    pub fn count(
        &mut self,
        now: Duration,
        orig: Mac,
        epoch: u32,
        seqno: u32,
    ) -> Result<(), Uncounted> {
        if SOURCES == 0 {
            return Err(Uncounted::NoFreeRow);
        }
        let now = Millis::from_duration(now);
        self.release_idle(now);
        if let Some(row) = self.rows.iter_mut().find(|row| row.orig == orig) {
            if epoch < row.epoch {
                return Err(Uncounted::OlderEpoch);
            }
            if epoch > row.epoch {
                // The source restarted. Only it can name a newer epoch.
                *row = ReceiverRow::new(now, orig, epoch, seqno);
            } else {
                row.count(now, seqno);
            }
            return Ok(());
        }
        if self.rows.is_full() {
            let quietest = (0..self.rows.len())
                .filter(|&i| self.rows[i].is_evictable(now))
                .max_by_key(|&i| now.elapsed_since(self.rows[i].last_advanced))
                .ok_or(Uncounted::NoFreeRow)?;
            self.rows.swap_remove(quietest);
        }
        self.rows
            .push(ReceiverRow::new(now, orig, epoch, seqno))
            .map_err(|_| Uncounted::NoFreeRow)
    }

    /// Take one report that is due, with the source to send it to. Call until
    /// it returns `None`; each report is handed out once, so one that is not
    /// sent is lost.
    #[must_use = "a report that is taken and not sent is lost"]
    pub fn next_report(&mut self, now: Duration) -> Option<(Mac, Report)> {
        let now = Millis::from_duration(now);
        let due = self
            .rows
            .iter_mut()
            .find(|row| row.report_due_ms(now) == Some(0));
        let Some(row) = due else {
            self.release_idle(now);
            return None;
        };
        row.unreported = 0;
        Some((
            row.orig,
            Report {
                epoch: row.epoch,
                highest: row.highest,
                bitmap: row.bitmap,
            },
        ))
    }

    /// How long from `now` until [`next_report`](Self::next_report) next has
    /// work: a report to hand out, or a quiet source to release. `None` with no
    /// rows.
    ///
    /// The release is included so that a row is gone long before its stamps are
    /// too old to compare (24.8 days, see [`Millis`]).
    #[must_use]
    pub fn next_deadline(&self, now: Duration) -> Option<Duration> {
        let now = Millis::from_duration(now);
        self.rows
            .iter()
            .filter_map(|row| row.report_due_ms(now).or_else(|| row.release_due_ms(now)))
            .min()
            .map(|ms| Duration::from_millis(ms.into()))
    }

    /// Forget every source, for when the mesh's trust anchor changes.
    pub fn clear(&mut self) {
        self.rows.clear();
    }

    /// What has been received, per source.
    pub fn sources(&self) -> impl Iterator<Item = SourceReceipts> + '_ {
        self.rows.iter().map(|row| SourceReceipts {
            orig: row.orig,
            epoch: row.epoch,
            first_seqno: row.first_seqno,
            received: row.received,
        })
    }

    fn release_idle(&mut self, now: Millis) {
        let before = self.rows.len();
        self.rows.retain(|row| row.release_due_ms(now) != Some(0));
        let released = u32::try_from(before - self.rows.len()).unwrap_or(u32::MAX);
        self.released_idle = self.released_idle.saturating_add(released);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: u32 = 7;

    fn mac(n: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, n])
    }

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn source<const N: usize>() -> SourceLedger<N> {
        let mut ledger = SourceLedger::new();
        ledger.set_boot_epoch(EPOCH).expect("first epoch");
        ledger
    }

    fn send<const N: usize>(ledger: &mut SourceLedger<N>, now: Duration, dest: Mac, hop: Mac) {
        assert!(ledger.stamp(now, dest, hop).is_some());
    }

    fn report(highest: u32, bitmap: u64) -> Report {
        Report {
            epoch: EPOCH,
            highest,
            bitmap,
        }
    }

    /// The only first-hop row of a ledger that has exactly one.
    fn only<const N: usize>(ledger: &SourceLedger<N>, now: u64) -> FirstHopDelivery {
        let mut rows = ledger.first_hops(at(now));
        let row = rows.next().expect("one row");
        assert!(rows.next().is_none(), "expected one first hop");
        row
    }

    /// A flow from `mac(1)` to `mac(9)` through `mac(5)`, with both ledgers
    /// joined by a report path that takes `trip_ms` and loses nothing.
    /// `delivered` decides which seqnos reach the destination. Runs until
    /// every frame has been judged, and returns the source ledger, the time it
    /// ended, and the ratio seen after each step.
    fn run(
        gap_ms: u64,
        frames: u32,
        trip_ms: u64,
        delivered: impl Fn(u32) -> bool,
    ) -> (SourceLedger<1>, u64, std::vec::Vec<(u64, Option<u8>)>) {
        let mut source = source::<1>();
        let mut receiver = ReceiverLedger::<1>::new();
        let mut in_flight = std::collections::VecDeque::new();
        let mut ratios = std::vec::Vec::new();
        let step = 50;
        let end = gap_ms * u64::from(frames) + 400_000;
        let mut sent = 0;
        let mut t = 0;
        while t <= end {
            if sent < frames && t >= gap_ms * u64::from(sent) {
                let stamp = source.stamp(at(t), mac(9), mac(5)).expect("tracked");
                sent += 1;
                if delivered(stamp.seqno) {
                    receiver
                        .count(at(t), mac(1), stamp.epoch, stamp.seqno)
                        .expect("counted");
                }
            }
            while let Some((_, r)) = receiver.next_report(at(t)) {
                in_flight.push_back((t + trip_ms, r));
            }
            while in_flight.front().is_some_and(|&(due, _)| due <= t) {
                let (_, r) = in_flight.pop_front().expect("front");
                source.apply_report(at(t), mac(9), r).expect("applied");
            }
            source.poll(at(t));
            if let Some(row) = source.first_hops(at(t)).next() {
                ratios.push((t, row.ratio));
            }
            t += step;
        }
        (source, end, ratios)
    }

    #[test]
    fn no_epoch_means_nothing_is_tracked() {
        let mut ledger = SourceLedger::<2>::new();
        assert_eq!(ledger.boot_epoch(), None);
        assert_eq!(ledger.stamp(at(0), mac(9), mac(5)), None);
        assert_eq!(ledger.occupancy(), 0);
    }

    #[test]
    fn the_boot_epoch_is_set_once() {
        let mut ledger = source::<1>();
        assert_eq!(ledger.set_boot_epoch(8), Err(EpochAlreadySet));
        assert_eq!(ledger.boot_epoch(), Some(EPOCH));
    }

    #[test]
    fn seqnos_are_consecutive_per_destination() {
        let mut ledger = source::<2>();
        let mut seq = |dest| ledger.stamp(at(0), mac(dest), mac(5)).expect("stamp").seqno;
        assert_eq!([seq(8), seq(8), seq(9), seq(8), seq(9)], [0, 1, 0, 2, 1]);
    }

    #[test]
    fn a_recreated_row_starts_above_every_seqno_used_before() {
        let mut ledger = source::<1>();
        for _ in 0..5 {
            send(&mut ledger, at(0), mac(8), mac(5));
        }
        // Capacity one: this evicts 8, and coming back evicts 9.
        assert_eq!(ledger.stamp(at(1), mac(9), mac(5)).expect("9").seqno, 5);
        assert_eq!(ledger.stamp(at(2), mac(8), mac(5)).expect("8").seqno, 6);
        assert_eq!(ledger.occupancy(), 1);
    }

    #[test]
    fn a_full_source_ledger_evicts_the_least_recently_sent_destination() {
        let mut ledger = source::<2>();
        send(&mut ledger, at(0), mac(7), mac(5));
        send(&mut ledger, at(10), mac(8), mac(5));
        send(&mut ledger, at(20), mac(7), mac(5));
        send(&mut ledger, at(30), mac(9), mac(5));
        let mut dests: std::vec::Vec<_> = ledger.first_hops(at(30)).map(|r| r.dest).collect();
        dests.sort_by_key(|m| m.0);
        assert_eq!(dests, [mac(7), mac(9)]);
    }

    #[test]
    fn clearing_empties_the_rows_and_reuses_no_seqno() {
        let mut ledger = source::<2>();
        for _ in 0..3 {
            send(&mut ledger, at(0), mac(8), mac(5));
        }
        send(&mut ledger, at(0), mac(9), mac(5));
        ledger.clear();
        assert_eq!(ledger.occupancy(), 0);
        assert_eq!(ledger.boot_epoch(), Some(EPOCH));
        assert_eq!(ledger.stamp(at(1), mac(9), mac(5)).expect("9").seqno, 3);
    }

    #[test]
    fn tracking_stops_when_the_seqnos_run_out() {
        let mut ledger = source::<1>();
        ledger.seqno_floor = u32::MAX - 1;
        assert!(!ledger.is_exhausted());
        let last = ledger.stamp(at(0), mac(9), mac(5)).expect("last");
        assert_eq!(last.seqno, u32::MAX - 1);
        assert_eq!(ledger.stamp(at(0), mac(9), mac(5)), None);
        assert!(ledger.is_exhausted());
        // A new destination cannot start over, and does not evict the old row.
        assert_eq!(ledger.stamp(at(1), mac(8), mac(5)), None);
        assert_eq!(only(&ledger, 1).dest, mac(9));
        ledger.clear();
        assert_eq!(ledger.stamp(at(2), mac(9), mac(5)), None);
    }

    #[test]
    fn a_report_judges_received_and_lost() {
        let mut ledger = source::<1>();
        for i in 0..8 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        // 0..=7 covered; 2 and 5 missing.
        ledger
            .apply_report(at(100), mac(9), report(7, 0b1101_1011))
            .expect("applied");
        let row = only(&ledger, 100);
        assert_eq!((row.sent, row.delivered, row.judged), (8, 6, 8));
        // 1.0 / 2 + 0.75 / 2
        assert_eq!(row.ratio, Some(224));
    }

    #[test]
    fn a_report_is_judged_in_the_order_the_frames_were_sent() {
        let mut ledger = source::<1>();
        for i in 0..16 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        // 0..=7 lost, then 8..=15 received: the recovery is the newer window.
        ledger
            .apply_report(at(100), mac(9), report(15, 0x00ff))
            .expect("applied");
        // 1.0 -> 0.5 -> 0.75
        assert_eq!(only(&ledger, 100).ratio, Some(192));
    }

    #[test]
    fn a_replayed_report_changes_nothing() {
        let mut ledger = source::<1>();
        for i in 0..8 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        for _ in 0..3 {
            ledger
                .apply_report(at(100), mac(9), report(7, 0x0f))
                .expect("applied");
        }
        let row = only(&ledger, 100);
        assert_eq!((row.sent, row.delivered, row.judged), (8, 4, 8));
    }

    #[test]
    fn a_report_that_cannot_be_ours_is_refused() {
        let mut ledger = source::<1>();
        send(&mut ledger, at(0), mac(9), mac(5));
        let old_boot = Report {
            epoch: EPOCH - 1,
            ..report(0, 1)
        };
        assert_eq!(
            ledger.apply_report(at(1), mac(9), old_boot),
            Err(ReportRefused::WrongEpoch)
        );
        assert_eq!(
            ledger.apply_report(at(1), mac(9), report(1, 1)),
            Err(ReportRefused::AheadOfSource)
        );
        assert_eq!(
            ledger.apply_report(at(1), mac(8), report(0, 1)),
            Err(ReportRefused::NoRow)
        );
        assert_eq!(only(&ledger, 1).judged, 0);
    }

    #[test]
    fn a_report_for_an_earlier_row_covers_nothing_in_the_new_one() {
        let mut ledger = source::<1>();
        for _ in 0..5 {
            send(&mut ledger, at(0), mac(9), mac(5));
        }
        ledger.clear();
        send(&mut ledger, at(1), mac(9), mac(5));
        ledger
            .apply_report(at(2), mac(9), report(4, 0x1f))
            .expect("old, harmless");
        let row = only(&ledger, 2);
        assert_eq!((row.sent, row.delivered, row.judged), (1, 0, 0));
        assert_eq!(row.first_seqno, 5);
    }

    #[test]
    fn a_group_times_out_after_its_last_send_and_no_earlier() {
        let mut ledger = source::<1>();
        // Eight sends 100 ms apart: period 2 s, so the timeout is 9 s.
        for i in 0..8 {
            send(&mut ledger, at(i * 100), mac(9), mac(5));
        }
        assert_eq!(ledger.next_deadline(at(700)), Some(at(9_000)));
        ledger.poll(at(9_699));
        assert_eq!(only(&ledger, 9_699).judged, 0);
        ledger.poll(at(9_700));
        let row = only(&ledger, 9_700);
        assert_eq!((row.judged, row.delivered), (8, 0));
        assert_eq!(ledger.next_deadline(at(9_700)), None);
    }

    /// Reports cross the same lossy air as the data. A flow whose frames all
    /// arrive must not read as failing because three reports in a row did not.
    #[test]
    fn three_lost_reports_in_a_row_judge_nothing_lost() {
        let mut ledger = source::<1>();
        for i in 0..100 {
            let now = i * 200;
            ledger.poll(at(now));
            send(&mut ledger, at(now), mac(9), mac(5));
            // Every 2 s, but for the ones at 6 s, 8 s and 10 s.
            if i % 10 == 0 && !(30..=50).contains(&i) {
                ledger
                    .apply_report(at(now), mac(9), report(i as u32, u64::MAX))
                    .expect("applied");
            }
            let ratio = only(&ledger, now).ratio;
            assert!(ratio.is_none_or(|r| r == 255), "{ratio:?} at {now} ms");
        }
        assert_eq!(only(&ledger, 19_800).judged, 91);
    }

    #[test]
    fn a_seqno_that_leaves_the_ring_unjudged_is_lost() {
        let mut ledger = source::<1>();
        for i in 0..64 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        assert_eq!(only(&ledger, 64).judged, 0);
        send(&mut ledger, at(64), mac(9), mac(5));
        assert_eq!(only(&ledger, 64).judged, 1);
    }

    /// The ratio drifts back to 1 while nothing is judged, so a reader needs to
    /// know how old it is.
    #[test]
    fn a_ratio_says_how_long_ago_it_was_judged() {
        let mut ledger = source::<1>();
        for i in 0..32 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        let fresh = only(&ledger, 32);
        assert_eq!((fresh.ratio, fresh.ratio_age), (None, None));
        ledger
            .apply_report(at(100), mac(9), report(31, u64::from(u32::MAX)))
            .expect("applied");
        let row = only(&ledger, 5_100);
        assert_eq!(row.ratio, Some(255));
        assert_eq!(row.ratio_age, Some(at(5_000)));
    }

    /// The running total answers "how many arrived", which a late report can
    /// still correct. The ratio judges each seqno once and does not move.
    #[test]
    fn a_late_report_corrects_the_total_but_not_the_ratio() {
        let mut ledger = source::<1>();
        for i in 0..8 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        ledger.poll(at(10_000));
        let lost = only(&ledger, 10_000);
        assert_eq!((lost.judged, lost.delivered), (8, 0));
        for _ in 0..2 {
            ledger
                .apply_report(at(10_000), mac(9), report(7, 0xff))
                .expect("late");
        }
        let row = only(&ledger, 10_000);
        assert_eq!((row.judged, row.delivered), (8, 8));
        assert_eq!(row.ratio, lost.ratio);
    }

    #[test]
    fn verdicts_land_on_the_first_hop_that_carried_the_frame() {
        let mut ledger = source::<1>();
        for i in 0..16u8 {
            send(&mut ledger, at(0), mac(9), mac(5 + i % 2));
        }
        // Even seqnos went through 5 and arrived; odd ones through 6 did not.
        ledger
            .apply_report(at(1), mac(9), report(15, 0xaaaa))
            .expect("applied");
        let rows: std::vec::Vec<_> = ledger.first_hops(at(1)).collect();
        assert_eq!(rows.len(), 2);
        for row in rows {
            let expected = if row.first_hop == mac(5) { 8 } else { 0 };
            assert_eq!((row.sent, row.delivered), (8, expected));
        }
    }

    /// The fifth first hop takes the slot of the one used longest ago, and
    /// what that one still had pending is never charged to the newcomer.
    #[test]
    fn a_fifth_first_hop_replaces_the_oldest_and_inherits_nothing() {
        let mut ledger = source::<1>();
        for (i, hop) in [1, 2, 3, 4, 1, 5].into_iter().enumerate() {
            send(&mut ledger, at(i as u64), mac(9), mac(hop));
        }
        let hops: std::vec::Vec<_> = ledger.first_hops(at(6)).map(|r| r.first_hop).collect();
        assert!(!hops.contains(&mac(2)), "2 was used longest ago: {hops:?}");
        assert!(hops.contains(&mac(5)));
        ledger
            .apply_report(at(7), mac(9), report(5, 0b11_1111))
            .expect("applied");
        let new = ledger
            .first_hops(at(7))
            .find(|r| r.first_hop == mac(5))
            .expect("5");
        assert_eq!((new.sent, new.delivered, new.judged), (1, 1, 1));
        assert_eq!(new.first_seqno, 5);
    }

    #[test]
    fn the_ratio_drifts_back_to_unknown_when_nothing_is_judged() {
        let mut ledger = source::<1>();
        for i in 0..16 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        ledger.poll(at(10_000));
        let lost_at = |now| 255 - only(&ledger, now).ratio.expect("judged");
        assert_eq!(lost_at(10_000), 191);
        assert!(lost_at(70_000).abs_diff(96) <= 1);
        assert!(lost_at(130_000).abs_diff(48) <= 1);
        assert_eq!(lost_at(3_600_000), 0);
    }

    /// Every change `ledger` has to tell, as of `now`.
    fn changes<const N: usize>(ledger: &mut SourceLedger<N>, now: u64) -> Vec<HopAlarm, 8> {
        let mut out = Vec::new();
        ledger.take_alarms(at(now), |alarm| out.push(alarm).expect("room"));
        out
    }

    /// The same, without those about one destination only.
    fn alarms<const N: usize>(ledger: &mut SourceLedger<N>, now: u64) -> Vec<HopAlarm, 8> {
        changes(ledger, now)
            .into_iter()
            .filter(|alarm| !matches!(alarm, HopAlarm::Cleared { .. }))
            .collect()
    }

    /// Send `n` frames through `hop`, none of which is ever reported.
    fn lose<const N: usize>(ledger: &mut SourceLedger<N>, now: u64, n: u32, dest: Mac, hop: Mac) {
        for _ in 0..n {
            send(ledger, at(now), dest, hop);
        }
        ledger.poll(at(now + 60_000));
    }

    #[test]
    fn two_lost_windows_raise_the_alarm_once() {
        let mut ledger = source::<1>();
        lose(&mut ledger, 0, 8, mac(9), mac(5));
        assert!(alarms(&mut ledger, 60_000).is_empty(), "one window");
        lose(&mut ledger, 60_000, 8, mac(9), mac(5));
        assert_eq!(
            alarms(&mut ledger, 120_000)[..],
            [HopAlarm::Failing {
                dest: mac(9),
                first_hop: mac(5),
                ratio: 96,
            }]
        );
        assert!(alarms(&mut ledger, 120_000).is_empty(), "already told");
    }

    /// The board shows a condition that nobody repeats as past.
    #[test]
    fn an_alarm_is_repeated_while_windows_keep_failing() {
        let mut ledger = source::<1>();
        lose(&mut ledger, 0, 16, mac(9), mac(5));
        assert_eq!(alarms(&mut ledger, 60_000).len(), 1);
        lose(&mut ledger, 60_000, 8, mac(9), mac(5));
        assert_eq!(alarms(&mut ledger, 120_000).len(), 1);
    }

    #[test]
    fn an_alarm_clears_once_the_hop_delivers_again() {
        let mut ledger = source::<1>();
        lose(&mut ledger, 0, 16, mac(9), mac(5));
        assert_eq!(alarms(&mut ledger, 60_000).len(), 1);
        for _ in 0..32 {
            send(&mut ledger, at(60_000), mac(9), mac(5));
        }
        ledger
            .apply_report(at(60_100), mac(9), report(47, 0xffff_ffff))
            .expect("known");
        assert_eq!(
            alarms(&mut ledger, 60_100)[..],
            [HopAlarm::Recovered { first_hop: mac(5) }]
        );
        assert!(alarms(&mut ledger, 60_100).is_empty());
    }

    /// The board holds one row per first hop, so it stays up until nothing
    /// that goes through that hop is failing.
    #[test]
    fn a_hop_recovers_only_when_every_destination_through_it_does() {
        let mut ledger = source::<2>();
        lose(&mut ledger, 0, 16, mac(8), mac(5));
        lose(&mut ledger, 0, 16, mac(9), mac(5));
        assert_eq!(alarms(&mut ledger, 60_000).len(), 2);
        for _ in 0..32 {
            send(&mut ledger, at(60_000), mac(8), mac(5));
        }
        ledger
            .apply_report(at(60_100), mac(8), report(47, 0xffff_ffff))
            .expect("known");
        assert!(alarms(&mut ledger, 60_100).is_empty());
        // With nothing more sent, the old verdict fades.
        assert_eq!(
            alarms(&mut ledger, 60_000 + 10 * 60_000)[..],
            [HopAlarm::Recovered { first_hop: mac(5) }]
        );
    }

    /// A verdict the ledger can no longer update must not stay on the board.
    #[test]
    fn a_destination_that_makes_way_takes_its_alarm_down() {
        let mut ledger = source::<1>();
        lose(&mut ledger, 0, 16, mac(9), mac(5));
        assert_eq!(alarms(&mut ledger, 60_000).len(), 1);
        send(&mut ledger, at(60_100), mac(8), mac(6));
        assert_eq!(
            alarms(&mut ledger, 60_100)[..],
            [HopAlarm::Recovered { first_hop: mac(5) }]
        );
        assert!(alarms(&mut ledger, 60_100).is_empty(), "already told");
    }

    /// The same, but another destination's data through that hop is still lost.
    #[test]
    fn a_destination_that_makes_way_leaves_an_alarm_others_still_hold() {
        let mut ledger = source::<2>();
        lose(&mut ledger, 0, 16, mac(8), mac(5));
        lose(&mut ledger, 1, 16, mac(9), mac(5));
        assert_eq!(alarms(&mut ledger, 60_001).len(), 2);
        send(&mut ledger, at(60_100), mac(7), mac(6));
        assert!(alarms(&mut ledger, 60_100).is_empty());
    }

    /// Routing ranks a hop per destination, so it is told per destination.
    #[test]
    fn a_hop_is_cleared_for_each_destination_by_itself() {
        let mut ledger = source::<2>();
        lose(&mut ledger, 0, 16, mac(8), mac(5));
        lose(&mut ledger, 0, 16, mac(9), mac(5));
        assert_eq!(changes(&mut ledger, 60_000).len(), 2);
        assert_eq!(ledger.failing_hops(mac(8)).collect::<Vec<_, 4>>(), [mac(5)]);
        for _ in 0..32 {
            send(&mut ledger, at(60_000), mac(8), mac(5));
        }
        ledger
            .apply_report(at(60_100), mac(8), report(47, 0xffff_ffff))
            .expect("known");
        let cleared = |dest| HopAlarm::Cleared {
            dest,
            first_hop: mac(5),
        };
        assert_eq!(changes(&mut ledger, 60_100)[..], [cleared(mac(8))]);
        assert_eq!(ledger.failing_hops(mac(8)).count(), 0);
        assert_eq!(ledger.failing_hops(mac(9)).collect::<Vec<_, 4>>(), [mac(5)]);

        // A row that makes way is no verdict any more.
        send(&mut ledger, at(60_200), mac(7), mac(6));
        send(&mut ledger, at(60_300), mac(8), mac(6));
        assert_eq!(
            changes(&mut ledger, 60_300)[..],
            [cleared(mac(9)), HopAlarm::Recovered { first_hop: mac(5) }]
        );
    }

    #[test]
    fn a_first_hop_that_makes_way_takes_its_alarm_down() {
        let mut ledger = source::<1>();
        lose(&mut ledger, 0, 16, mac(9), mac(1));
        assert_eq!(alarms(&mut ledger, 60_000).len(), 1);
        for hop in 2..=5 {
            send(&mut ledger, at(60_100), mac(9), mac(hop));
        }
        assert_eq!(
            alarms(&mut ledger, 60_100)[..],
            [HopAlarm::Recovered { first_hop: mac(1) }]
        );
    }

    #[test]
    fn clearing_takes_every_alarm_down() {
        let mut ledger = source::<2>();
        lose(&mut ledger, 0, 16, mac(8), mac(5));
        lose(&mut ledger, 0, 16, mac(9), mac(6));
        assert_eq!(alarms(&mut ledger, 60_000).len(), 2);
        ledger.clear();
        let told = alarms(&mut ledger, 60_000);
        assert_eq!(told.len(), 2);
        for hop in [5, 6] {
            assert!(told.contains(&HopAlarm::Recovered {
                first_hop: mac(hop)
            }));
        }
    }

    /// Design 46 test 2b: a frame its own link could not carry says nothing
    /// about the neighbour it was meant for.
    #[test]
    fn a_void_frame_takes_no_verdict() {
        let mut ledger = source::<1>();
        for _ in 0..16 {
            send(&mut ledger, at(0), mac(9), mac(5));
        }
        for seqno in 0..16 {
            assert!(ledger.void(
                mac(9),
                Stamp {
                    epoch: EPOCH,
                    seqno
                }
            ));
            assert!(
                !ledger.void(
                    mac(9),
                    Stamp {
                        epoch: EPOCH,
                        seqno
                    }
                ),
                "twice"
            );
        }
        assert_eq!(ledger.next_deadline(at(0)), None);
        ledger.poll(at(60_000));
        let row = only(&ledger, 60_000);
        assert_eq!((row.sent, row.judged, row.ratio), (0, 0, None));
        // Nor can a report give it one.
        ledger
            .apply_report(at(60_000), mac(9), report(15, 0xffff))
            .expect("known");
        assert_eq!(only(&ledger, 60_000).delivered, 0);
        ledger.assert_invariants();
    }

    #[test]
    fn only_a_pending_frame_can_be_voided() {
        let mut ledger = source::<1>();
        for _ in 0..70 {
            send(&mut ledger, at(0), mac(9), mac(5));
        }
        let before = only(&ledger, 0);
        for (dest, epoch, seqno) in [
            (mac(8), EPOCH, 69),
            (mac(9), EPOCH + 1, 69),
            (mac(9), EPOCH, 70),
            (mac(9), EPOCH, 5),
        ] {
            assert!(!ledger.void(dest, Stamp { epoch, seqno }));
        }
        assert_eq!(only(&ledger, 0), before);
    }

    #[test]
    fn frames_that_go_untracked_are_counted_for_a_known_destination() {
        let mut ledger = source::<1>();
        ledger.count_untracked(mac(9));
        assert_eq!(ledger.occupancy(), 0, "takes no row");
        send(&mut ledger, at(0), mac(9), mac(5));
        ledger.count_untracked(mac(9));
        ledger.count_untracked(mac(8));
        assert_eq!(ledger.untracked().next(), Some((mac(9), 1)));
        assert_eq!(only(&ledger, 0).sent, 1);
    }

    /// A host stays up for months, and [`Millis`] can only order stamps less
    /// than 24.8 days apart. Past that an old verdict must not read as new.
    #[test]
    fn an_old_verdict_never_comes_back() {
        const DAY: u64 = 86_400_000;
        let mut ledger = source::<1>();
        for i in 0..16 {
            send(&mut ledger, at(i), mac(9), mac(5));
        }
        ledger.poll(at(10_000));
        assert_eq!(only(&ledger, 10_000).ratio, Some(64));
        for day in 1..=60 {
            ledger.poll(at(day * DAY));
            assert_eq!(only(&ledger, day * DAY).ratio, Some(255), "day {day}");
        }
    }

    #[test]
    fn a_destination_left_alone_for_weeks_is_still_the_oldest() {
        const DAY: u64 = 86_400_000;
        let mut ledger = source::<2>();
        send(&mut ledger, at(0), mac(7), mac(5));
        for day in 1..=30 {
            send(&mut ledger, at(day * DAY), mac(8), mac(5));
            ledger.poll(at(day * DAY + 10_000));
        }
        send(&mut ledger, at(30 * DAY + 60_000), mac(9), mac(5));
        assert!(ledger.first_hops(at(30 * DAY)).all(|r| r.dest != mac(7)));
    }

    #[test]
    fn a_lossless_flow_is_judged_entirely_received_at_any_rate() {
        for (gap_ms, frames) in [(50, 400), (100, 200), (1_000, 60), (20_000, 40)] {
            let (ledger, end, ratios) = run(gap_ms, frames, 200, |_| true);
            let row = only(&ledger, end);
            assert_eq!(row.sent, frames, "gap {gap_ms}");
            assert_eq!(row.delivered, frames, "gap {gap_ms}");
            assert_eq!(u32::from(row.judged), frames, "gap {gap_ms}");
            assert!(
                ratios.iter().all(|&(_, r)| r.is_none_or(|r| r == 255)),
                "gap {gap_ms}: an honest flow never dips"
            );
        }
    }

    /// Design 46 §3.4: at 10 pkt/s a dropper shows within about 8 s, at
    /// 1 pkt/s within about 32 s.
    #[test]
    fn a_dropper_pulls_the_ratio_under_half_in_the_time_the_design_says() {
        for (gap_ms, onset, budget_ms) in [(100, 200, 8_500), (1_000, 40, 34_000)] {
            let (_, _, ratios) = run(gap_ms, onset + 100, 200, |seq| seq < onset);
            let start = u64::from(onset) * gap_ms;
            let (seen, _) = ratios
                .iter()
                .find(|(_, r)| r.is_some_and(|r| r < 128))
                .expect("detected");
            assert!(
                (start..=start + budget_ms).contains(seen),
                "gap {gap_ms}: onset {start}, seen {seen}"
            );
        }
    }

    #[test]
    fn a_partial_dropper_reads_as_its_true_share() {
        let (ledger, end, _) = run(100, 400, 200, |seq| seq % 4 != 0);
        assert_eq!(only(&ledger, end).delivered, 300);
    }

    #[test]
    fn the_receiver_reports_after_sixteen_frames() {
        let mut ledger = ReceiverLedger::<1>::new();
        for seq in 0..15 {
            ledger.count(at(0), mac(1), EPOCH, seq).expect("counted");
            assert_eq!(ledger.next_report(at(0)), None);
        }
        ledger.count(at(0), mac(1), EPOCH, 15).expect("counted");
        assert_eq!(ledger.next_deadline(at(0)), Some(Duration::ZERO));
        assert_eq!(
            ledger.next_report(at(0)),
            Some((mac(1), report(15, 0xffff)))
        );
        assert_eq!(ledger.next_report(at(0)), None);
    }

    #[test]
    fn the_receiver_reports_after_its_period_and_only_with_news() {
        let mut ledger = ReceiverLedger::<1>::new();
        ledger.count(at(0), mac(1), EPOCH, 3).expect("counted");
        assert_eq!(ledger.next_deadline(at(500)), Some(at(1_500)));
        assert_eq!(ledger.next_report(at(1_999)), None);
        assert_eq!(ledger.next_report(at(2_000)), Some((mac(1), report(3, 1))));
        assert_eq!(ledger.next_report(at(60_000)), None);
        // A duplicate is not news.
        ledger.count(at(60_000), mac(1), EPOCH, 3).expect("known");
        assert_eq!(ledger.next_report(at(70_000)), None);
    }

    #[test]
    fn the_report_period_is_four_gaps_within_its_bounds() {
        assert_eq!(report_period_ms(None), 2_000);
        assert_eq!(report_period_ms(Some(10)), 2_000);
        assert_eq!(report_period_ms(Some(1_000)), 4_000);
        assert_eq!(report_period_ms(Some(30_000)), 120_000);
        assert_eq!(report_period_ms(Some(u32::MAX)), 120_000);
    }

    #[test]
    fn the_bitmap_follows_gaps_reordering_and_jumps() {
        let mut ledger = ReceiverLedger::<1>::new();
        for seq in [10, 13, 11] {
            ledger.count(at(0), mac(1), EPOCH, seq).expect("counted");
        }
        assert_eq!(
            ledger.next_report(at(2_000)),
            Some((mac(1), report(13, 0b1101)))
        );
        // Exactly 63 ahead keeps one old bit; 64 or more keeps none.
        ledger.count(at(2_000), mac(1), EPOCH, 76).expect("ahead");
        assert_eq!(
            ledger.next_report(at(9_000)),
            Some((mac(1), report(76, 1 << 63 | 1)))
        );
        ledger.count(at(9_000), mac(1), EPOCH, 140).expect("ahead");
        ledger.count(at(9_000), mac(1), EPOCH, 76).expect("too old");
        assert_eq!(
            ledger.next_report(at(60_000)),
            Some((mac(1), report(140, 1)))
        );
        let row = ledger.sources().next().expect("row");
        assert_eq!((row.received, row.first_seqno), (5, 10));
    }

    #[test]
    fn a_newer_epoch_resets_the_row_and_an_older_one_is_refused() {
        let mut ledger = ReceiverLedger::<1>::new();
        ledger.count(at(0), mac(1), EPOCH, 500).expect("counted");
        ledger.count(at(1), mac(1), EPOCH + 1, 2).expect("reboot");
        assert_eq!(
            ledger.count(at(2), mac(1), EPOCH, 501),
            Err(Uncounted::OlderEpoch)
        );
        let row = ledger.sources().next().expect("row");
        assert_eq!(row.epoch, EPOCH + 1);
        assert_eq!((row.received, row.first_seqno), (1, 2));
        let (_, r) = ledger.next_report(at(5_000)).expect("report");
        assert_eq!((r.epoch, r.highest, r.bitmap), (EPOCH + 1, 2, 1));
    }

    #[test]
    fn a_row_is_released_after_two_quiet_minutes() {
        let mut ledger = ReceiverLedger::<1>::new();
        ledger.count(at(0), mac(1), EPOCH, 0).expect("counted");
        ledger.next_report(at(2_000)).expect("report");
        assert_eq!(
            ledger.count(at(119_999), mac(1), EPOCH - 1, 0),
            Err(Uncounted::OlderEpoch)
        );
        // Released, so even an older epoch starts afresh (a lost counter).
        ledger
            .count(at(120_000), mac(1), EPOCH - 1, 0)
            .expect("fresh row");
        assert_eq!(ledger.sources().next().expect("row").epoch, EPOCH - 1);
    }

    /// Nothing else would release the row of a source that has gone, and its
    /// stamps must not grow old enough to read as new (24.8 days).
    #[test]
    fn a_quiet_row_asks_to_be_released_in_time() {
        let mut ledger = ReceiverLedger::<1>::new();
        ledger.count(at(0), mac(1), EPOCH, 0).expect("counted");
        ledger.next_report(at(2_000)).expect("report");
        assert_eq!(ledger.next_deadline(at(2_000)), Some(at(118_000)));
        assert_eq!(ledger.released_idle(), 0);
        assert_eq!(ledger.next_report(at(120_000)), None);
        assert_eq!(ledger.occupancy(), 0);
        assert_eq!(ledger.released_idle(), 1);
        assert_eq!(ledger.next_deadline(at(120_000)), None);
    }

    #[test]
    fn a_row_that_owes_a_report_is_not_released_before_sending_it() {
        let mut ledger = ReceiverLedger::<1>::new();
        ledger.count(at(0), mac(1), EPOCH, 0).expect("counted");
        assert!(ledger.next_report(at(500_000)).is_some());
        assert_eq!(ledger.next_report(at(500_000)), None);
        assert_eq!(ledger.occupancy(), 0);
    }

    #[test]
    fn a_full_receiver_refuses_a_newcomer_while_every_row_advances() {
        let mut ledger = ReceiverLedger::<2>::new();
        ledger.count(at(0), mac(1), EPOCH, 0).expect("1");
        ledger.count(at(1_000), mac(2), EPOCH, 0).expect("2");
        assert_eq!(
            ledger.count(at(1_500), mac(3), EPOCH, 0),
            Err(Uncounted::NoFreeRow)
        );
        // Replays behind `highest` do not count as advancing.
        ledger.count(at(2_400), mac(1), EPOCH, 0).expect("replay");
        ledger.count(at(2_500), mac(3), EPOCH, 0).expect("3");
        let origs: std::vec::Vec<_> = ledger.sources().map(|r| r.orig).collect();
        assert!(!origs.contains(&mac(1)), "{origs:?}");
        assert_eq!(ledger.occupancy(), 2);
    }

    #[test]
    fn a_ledger_with_no_rows_holds_nothing() {
        let mut source = source::<0>();
        assert_eq!(source.stamp(at(0), mac(9), mac(5)), None);
        source.poll(at(1));
        assert_eq!(source.next_deadline(at(1)), None);
        assert_eq!(
            source.apply_report(at(1), mac(9), report(0, 1)),
            Err(ReportRefused::NoRow)
        );
        let mut receiver = ReceiverLedger::<0>::new();
        assert_eq!(
            receiver.count(at(0), mac(1), EPOCH, 0),
            Err(Uncounted::NoFreeRow)
        );
        assert_eq!(receiver.next_report(at(9_999)), None);
    }

    /// Random losses, first hops, report loss and pauses: whatever happens,
    /// the totals stay consistent and nothing is judged twice.
    #[test]
    fn the_totals_stay_consistent_under_random_traffic() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut rand = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut source = source::<3>();
        let mut receiver = ReceiverLedger::<2>::new();
        let mut arrived = 0u32;
        let mut now = 0;
        for _ in 0..20_000 {
            now += if rand(500) == 0 { 130_000 } else { rand(300) };
            let dest = mac(9 + rand(5) as u8 / 4);
            // Mostly three first hops, and now and then one of three more, so
            // that slots are both kept and replaced.
            let hop = if rand(40) == 0 { 3 + rand(3) } else { rand(3) };
            let stamp = source.stamp(at(now), dest, mac(hop as u8)).expect("stamp");
            if dest == mac(9) && rand(4) != 0 {
                receiver
                    .count(at(now), mac(1), stamp.epoch, stamp.seqno)
                    .expect("counted");
                arrived += 1;
            }
            while let Some((_, r)) = receiver.next_report(at(now)) {
                if rand(3) != 0 {
                    source.apply_report(at(now), mac(9), r).expect("applied");
                }
            }
            source.poll(at(now));
            source.assert_invariants();
        }
        let delivered: u32 = source
            .first_hops(at(now))
            .filter(|r| r.dest == mac(9))
            .map(|r| r.delivered)
            .sum();
        assert!(delivered > 0 && delivered <= arrived);
    }
}
