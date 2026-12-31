//! Whether this node keeps up with what it is asked to carry: the frames each
//! link failed to send, the frames a full outgoing buffer refused, and the
//! entries a full table had no room for.
//!
//! The router sees none of this for itself, because it plans frames and a driver
//! sends them. So the drivers report each outcome
//! ([`CentralRouter::record_tx`](crate::CentralRouter::record_tx),
//! [`record_tx_drop`](crate::CentralRouter::record_tx_drop) and
//! [`record_staged`](crate::CentralRouter::record_staged)), and the state lives
//! here so that a board has it too.
//!
//! **Only what this node dropped itself.** A frame a radio module or an
//! operating system accepts and then loses was sent, as far as anything here
//! can tell.

use interfaces::time::Millis;
use wayfinder_alarm::AlarmKind;
use wayfinder_alarm::Severity;
use wayfinder_alarm::Subject;
use wayfinder_alarm::alarm;

/// Why a link did not send a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxDrop {
    /// The medium or the queue in front of it had no room. The link works.
    Busy,
    /// The link failed, or could not carry this frame at all.
    Failed,
}

/// What one interface has failed to send. See
/// [`CentralRouter::interface_tx_drops`](crate::CentralRouter::interface_tx_drops).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct InterfaceTxDrops {
    /// Frames dropped because the medium was busy, since startup. Saturates.
    pub busy: u32,
    /// Frames dropped because the link failed, since startup. Saturates.
    pub failed: u32,
    /// The share of recent frames dropped for either reason, 0 to 1: smoothed
    /// over about the last 16, and 0 once nothing has been sent for a minute.
    pub ratio: f64,
}

/// Frames one interface held back because their class was below the link's
/// lowest ([`tx_priority_min`](crate::CentralRouter::tx_priority_min), design
/// 72 §3.6), since startup, by class. Each saturates. See
/// [`CentralRouter::interface_class_drops`](crate::CentralRouter::interface_class_drops).
///
/// No urgent or control count: no lowest class refuses either.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClassDrops {
    /// Bulk frames held back.
    pub bulk: u32,
    /// Normal frames held back.
    pub normal: u32,
}

impl ClassDrops {
    /// Count one frame of `class` held back.
    pub(crate) fn note(&mut self, class: crate::class::TrafficClass) {
        use crate::class::TrafficClass::*;
        let n = match class {
            Bulk => &mut self.bulk,
            Normal => &mut self.normal,
            Urgent | Control => return,
        };
        *n = n.saturating_add(1);
    }
}

/// A smoothed share of events that went wrong, in 1/65535ths.
///
/// Weighted per event and not per second, so it means the same on a link
/// sending a frame a minute as on one sending thousands a second.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LossShare(u16);

impl LossShare {
    /// Fold in one event.
    pub(crate) fn note(&mut self, lost: bool) {
        // Weight 1/16, rounded away from zero so that neither end sticks short
        // of its target.
        let gap = if lost { u16::MAX - self.0 } else { self.0 };
        let step = gap.div_ceil(16);
        self.0 = if lost { self.0 + step } else { self.0 - step };
    }

    /// Whether enough has gone wrong lately to say so: a quarter. From a clean
    /// start that takes five losses in a row.
    pub(crate) fn is_high(self) -> bool {
        self.0 > u16::MAX / 4
    }

    /// The share, 0 to 1.
    fn ratio(self) -> f64 {
        f64::from(self.0) / f64::from(u16::MAX)
    }
}

/// How long after the last send its share still counts as recent.
const RECENT_MS: u32 = 60_000;

/// One interface's send outcomes.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TxDrops {
    busy: u32,
    failed: u32,
    busy_share: LossShare,
    failed_share: LossShare,
    /// When the last outcome was reported.
    last: Millis,
}

impl TxDrops {
    /// Fold in one outcome, `None` being a frame that was sent. Returns whether
    /// the reason it was dropped for is now a persistent one.
    pub(crate) fn note(&mut self, now: Millis, drop: Option<TxDrop>) -> bool {
        self.last = now;
        self.busy_share.note(drop == Some(TxDrop::Busy));
        self.failed_share.note(drop == Some(TxDrop::Failed));
        match drop {
            None => false,
            Some(TxDrop::Busy) => {
                self.busy = self.busy.saturating_add(1);
                self.busy_share.is_high()
            }
            Some(TxDrop::Failed) => {
                self.failed = self.failed.saturating_add(1);
                self.failed_share.is_high()
            }
        }
    }

    /// The counts, and the recent share as of `now`.
    pub(crate) fn read(&self, now: Millis) -> InterfaceTxDrops {
        let recent = now.elapsed_since(self.last) <= RECENT_MS;
        InterfaceTxDrops {
            busy: self.busy,
            failed: self.failed,
            ratio: if recent {
                // Each share rounds on its own, so the sum can pass one.
                (self.busy_share.ratio() + self.failed_share.ratio()).min(1.0)
            } else {
                0.0
            },
        }
    }
}

/// Raise the alarm that `table` had no room for something it was given.
///
/// One alarm for the node and not one per table, so a crowded mesh fills one
/// row of the board. The detail names the table that ran out most recently.
#[cold]
#[inline(never)]
pub(crate) fn report_full_table(severity: Severity, table: &'static str) {
    alarm!(
        severity,
        AlarmKind::TableSaturation,
        Subject::None,
        "table={}",
        table
    );
}

/// The alarms `f` raises.
#[cfg(test)]
pub(crate) fn alarms(f: impl FnOnce()) -> std::vec::Vec<wayfinder_alarm::Alarm> {
    let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
    wayfinder_alarm::with_board(&board, f);
    board.snapshot().alarms
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::vec::Vec;

    use batman::wire::BATMAN_VERSION;
    use batman::wire::BatmanOgmPacket;
    use batman::wire::BatmanPacketType;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use wayfinder_alarm::AlarmKind;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    use super::*;
    use crate::CentralRouter;
    use crate::DEFAULT_BATMAN_ETHER_TYPE;
    use crate::MAX_INTERFACES;
    use crate::ORIGINATOR_CAPACITY;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn ms(n: u32) -> Millis {
        Millis::from_millis(n)
    }

    // ── the share ──────────────────────────────────────────────────────────

    #[test]
    fn five_losses_in_a_row_are_high_and_four_are_not() {
        let mut share = LossShare::default();
        for _ in 0..4 {
            share.note(true);
        }
        assert!(!share.is_high());
        share.note(true);
        assert!(share.is_high());
    }

    #[test]
    fn one_loss_in_ten_never_becomes_high() {
        let mut share = LossShare::default();
        for i in 0..10_000 {
            share.note(i % 10 == 0);
            assert!(!share.is_high(), "after {i}");
        }
    }

    /// Neither end may wrap or stick: all lost reads as (almost) one, and a
    /// recovered link reads as (almost) nothing.
    #[test]
    fn the_share_reaches_both_ends() {
        let mut share = LossShare::default();
        for _ in 0..1000 {
            share.note(true);
        }
        assert!(share.ratio() > 0.99 && share.ratio() <= 1.0);
        for _ in 0..1000 {
            share.note(false);
        }
        assert!(share.ratio() < 0.01);
    }

    // ── one interface's drops ──────────────────────────────────────────────

    /// The two reasons lead to different alarms, so a busy link must never
    /// look broken, nor a broken one busy.
    #[test]
    fn each_reason_is_counted_and_judged_apart() {
        let mut drops = TxDrops::default();
        for _ in 0..20 {
            drops.note(ms(1), Some(TxDrop::Busy));
        }
        assert!(!drops.note(ms(1), Some(TxDrop::Failed)));
        assert!(drops.note(ms(1), Some(TxDrop::Busy)));
        let read = drops.read(ms(1));
        assert_eq!((read.busy, read.failed), (21, 1));
        assert!(read.ratio > 0.5 && read.ratio <= 1.0, "{}", read.ratio);
    }

    #[test]
    fn a_sent_frame_is_never_persistent_and_lowers_the_ratio() {
        let mut drops = TxDrops::default();
        for _ in 0..20 {
            drops.note(ms(1), Some(TxDrop::Busy));
        }
        let before = drops.read(ms(1)).ratio;
        assert!(!drops.note(ms(1), None));
        assert!(drops.read(ms(1)).ratio < before);
    }

    /// A link that has gone quiet has no recent sends to have lost, so an old
    /// share must not be reported as a current one. The counts stay.
    #[test]
    fn the_ratio_lapses_when_nothing_is_sent() {
        let mut drops = TxDrops::default();
        for _ in 0..20 {
            drops.note(ms(1000), Some(TxDrop::Failed));
        }
        assert!(drops.read(ms(61_000)).ratio > 0.5);
        let later = drops.read(ms(61_001));
        assert_eq!(later.ratio, 0.0);
        assert_eq!(later.failed, 20);
    }

    #[test]
    fn the_counts_saturate() {
        let mut drops = TxDrops {
            busy: u32::MAX,
            failed: u32::MAX,
            ..Default::default()
        };
        drops.note(ms(1), Some(TxDrop::Busy));
        drops.note(ms(1), Some(TxDrop::Failed));
        let read = drops.read(ms(1));
        assert_eq!((read.busy, read.failed), (u32::MAX, u32::MAX));
    }

    // ── on the router ──────────────────────────────────────────────────────

    fn router() -> CentralRouter {
        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_ogm(
            0,
            Duration::from_secs(1),
            Duration::from_secs(8),
            Duration::ZERO,
        );
        router
    }

    /// Hand `router` an OGM from `orig`, as sent by `src`.
    fn ogm(router: &mut CentralRouter, now: Duration, src: Mac, orig: Mac, seqno: u32) {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm as u8,
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: seqno.to_be(),
            orig,
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        frame(router, now, src, ogm.as_bytes());
    }

    fn frame(router: &mut CentralRouter, now: Duration, src: Mac, payload: &[u8]) {
        let mut raw = Vec::new();
        raw.extend_from_slice(Mac::BROADCAST.as_bytes());
        raw.extend_from_slice(src.as_bytes());
        raw.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        raw.extend_from_slice(payload);
        let mut tx = [0u8; 1500];
        router.handle_frame(
            now,
            0,
            LinkFrame::ref_from_bytes(&raw).unwrap(),
            &mut tx,
            &mut (),
        );
    }

    #[test]
    fn a_router_reports_each_interfaces_drops() {
        let mut router = router();
        let now = Duration::from_secs(1);
        router.record_tx(0, 100, now);
        router.record_tx_drop(1, TxDrop::Busy, now);
        router.record_tx_drop(1, TxDrop::Failed, now);

        assert_eq!(
            router.interface_tx_drops(0, now),
            Some(InterfaceTxDrops::default())
        );
        let one = router.interface_tx_drops(1, now).unwrap();
        assert_eq!((one.busy, one.failed), (1, 1));
        assert!(one.ratio > 0.0);
        assert_eq!(router.interface_tx_drops(2, now), None);
        // Past the interfaces the router tracks: ignored, not a panic.
        assert!(!router.record_tx_drop(MAX_INTERFACES, TxDrop::Busy, now));
    }

    #[test]
    fn a_full_outgoing_buffer_is_counted_and_becomes_persistent() {
        let mut router = router();
        assert!(!router.record_staged(8, 0));
        assert_eq!(router.staging_drops(), 0);
        // What a one-slot board makes of a single large burst.
        assert!(!router.record_staged(1, 9), "one pass is a burst");
        for _ in 0..3 {
            assert!(!router.record_staged(1, 1));
        }
        assert!(router.record_staged(1, 1), "five passes in a row are not");
        assert_eq!(router.staging_drops(), 13);
    }

    fn orig(n: usize) -> Mac {
        Mac([2, 0, 0, 0, (n >> 8) as u8, n as u8])
    }

    #[test]
    fn a_full_routing_table_raises_an_alarm_once_it_evicts() {
        let mut router = router();
        let raised = alarms(|| {
            for n in 0..ORIGINATOR_CAPACITY {
                ogm(&mut router, Duration::from_secs(1), mac(2), orig(n), 1);
            }
        });
        assert!(raised.is_empty(), "full is not yet forgetting: {raised:?}");

        let raised = alarms(|| {
            for n in 0..3 {
                let new = orig(ORIGINATOR_CAPACITY + n);
                ogm(&mut router, Duration::from_secs(2), mac(2), new, 1);
            }
        });
        assert_eq!(raised.len(), 1, "{raised:?}");
        assert_eq!(raised[0].kind, AlarmKind::TableSaturation);
        assert_eq!(raised[0].count, 3);
        assert_eq!(raised[0].detail.as_str(), "table=originators");
    }

    #[test]
    fn hearing_more_links_than_fit_raises_an_alarm() {
        let mut router = router();
        let capacity = crate::link_quality::LINK_QUALITY_CAPACITY;
        let mut hear = |n: usize| {
            ogm(&mut router, Duration::from_secs(1), orig(n), mac(2), 1);
        };
        let raised = alarms(|| (0..capacity).for_each(&mut hear));
        assert!(raised.is_empty(), "{raised:?}");
        let raised = alarms(|| hear(capacity));
        assert_eq!(raised[0].kind, AlarmKind::TableSaturation);
        assert_eq!(raised[0].detail.as_str(), "table=link_quality");
    }

    #[test]
    fn joining_more_groups_than_fit_raises_an_alarm() {
        let mut router = router();
        let (_, capacity) = router.local_mcast_occupancy();
        let groups: Vec<Mac> = (0..=capacity).map(orig).collect();
        let raised = alarms(|| router.set_local_mcast_groups(Duration::ZERO, &groups[..capacity]));
        assert!(raised.is_empty(), "{raised:?}");
        let raised = alarms(|| router.set_local_mcast_groups(Duration::ZERO, &groups));
        assert_eq!(raised[0].kind, AlarmKind::TableSaturation);
        assert_eq!(raised[0].detail.as_str(), "table=local_mcast_groups");
    }
}
