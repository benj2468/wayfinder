//! Whether this node keeps up with what it is asked to carry: the frames each
//! link failed to send, the frames a full outgoing buffer refused, and whether
//! control traffic arrives faster than the mesh's own schedule explains.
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

/// A smoothed share of events that went wrong, in 1/65535ths.
///
/// Weighted per event and not per second, so it means the same on a link
/// sending a frame a minute as on one sending thousands a second.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LossShare(u16);

impl LossShare {
    /// Fold in one event.
    pub(crate) fn note(&mut self, lost: bool) {
        let _ = lost;
    }

    /// Whether enough has gone wrong lately to say so: a quarter. From a clean
    /// start that takes five losses in a row.
    pub(crate) fn is_high(self) -> bool {
        false
    }

    /// The share, 0 to 1.
    fn ratio(self) -> f64 {
        f64::from(self.0) / f64::from(u16::MAX)
    }
}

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
        let _ = (now, drop, self.last);
        false
    }

    /// The counts, and the recent share as of `now`.
    pub(crate) fn read(&self, now: Millis) -> InterfaceTxDrops {
        let _ = now;
        InterfaceTxDrops {
            busy: self.busy,
            failed: self.failed,
            ratio: self.busy_share.ratio() + self.failed_share.ratio(),
        }
    }
}

/// Counts one interface's control frames, over windows of at least
/// [`CONTROL_WINDOW_MS`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ControlRate {
    /// When the window opened. Meaningless while `frames` is zero.
    since: Millis,
    frames: u32,
}

/// The shortest window a control-frame rate is judged over: long enough that a
/// burst of answers to one OGM does not look like a flood.
const CONTROL_WINDOW_MS: u32 = 10_000;

impl ControlRate {
    /// Count one frame. When that closes a window, returns its length in
    /// milliseconds and how many frames it held, and starts another.
    pub(crate) fn note(&mut self, now: Millis) -> Option<(u32, u32)> {
        let _ = (now, self.since, self.frames, CONTROL_WINDOW_MS);
        None
    }
}

/// The most control frames an interface should receive in `window_ms`, with
/// room to spare.
///
/// Assumes the other nodes on the link are configured like this one.
pub(crate) fn most_control_frames(
    window_ms: u32,
    neighbors: usize,
    originators: usize,
    i_min_ms: u32,
    keepalive_ms: Option<u32>,
) -> u32 {
    let _ = (window_ms, neighbors, originators, i_min_ms, keepalive_ms);
    u32::MAX
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;
    use std::vec::Vec;

    use batman::wire::BATMAN_VERSION;
    use batman::wire::BatmanOgmPacket;
    use batman::wire::BatmanPacketType;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use wayfinder_alarm::Alarm;
    use wayfinder_alarm::AlarmKind;
    use wayfinder_alarm::SharedBoard;
    use wayfinder_alarm::Subject;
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

    /// The alarms `f` raises.
    fn alarms(f: impl FnOnce()) -> Vec<Alarm> {
        let board = Arc::new(SharedBoard::new());
        wayfinder_alarm::with_board(&board, f);
        board.snapshot().alarms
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

    // ── the control rate ───────────────────────────────────────────────────

    #[test]
    fn a_window_closes_once_and_the_next_starts_empty() {
        let mut rate = ControlRate::default();
        assert_eq!(rate.note(ms(5_000)), None);
        assert_eq!(rate.note(ms(14_999)), None);
        assert_eq!(rate.note(ms(15_000)), Some((10_000, 3)));
        assert_eq!(rate.note(ms(15_001)), None);
        assert_eq!(rate.note(ms(25_001)), Some((10_000, 2)));
    }

    /// The expected rate grows with everything that makes a mesh louder, and no
    /// input overflows it.
    #[test]
    fn what_is_expected_follows_the_mesh() {
        let base = most_control_frames(10_000, 2, 5, 1_000, None);
        assert!(most_control_frames(10_000, 4, 5, 1_000, None) > base);
        assert!(most_control_frames(10_000, 2, 50, 1_000, None) > base);
        assert!(most_control_frames(10_000, 2, 5, 100, None) > base);
        assert!(most_control_frames(10_000, 2, 5, 1_000, Some(100)) > base);
        assert!(most_control_frames(20_000, 2, 5, 1_000, None) > base);
        // A node that knows nobody yet still allows for somebody.
        assert!(most_control_frames(10_000, 0, 0, 1_000, None) > 0);
        assert_eq!(
            most_control_frames(u32::MAX, usize::MAX, usize::MAX, 0, Some(0)),
            u32::MAX
        );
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
        assert!(!router.record_staged(8, 1), "one refusal is a burst");
        assert!(router.record_staged(8, 8));
        assert_eq!(router.staging_drops(), 9);
    }

    #[test]
    fn a_flood_of_ogms_raises_one_alarm_against_its_interface() {
        let raised = alarms(|| {
            let mut router = router();
            // One neighbour repeating itself 100 times a second for 25 s.
            for i in 0..2_500u32 {
                let now = Duration::from_millis(u64::from(i) * 10);
                ogm(&mut router, now, mac(2), mac(2), 1);
            }
        });
        assert_eq!(raised.len(), 1, "{raised:?}");
        assert_eq!(raised[0].kind, AlarmKind::TrafficFlood);
        assert_eq!(raised[0].subject, Subject::Interface(0));
        assert_eq!(raised[0].count, 2, "once for each full window");
    }

    /// A busy link is not a flood: data arrives as fast as somebody sends it.
    #[test]
    fn data_is_never_a_flood() {
        let raised = alarms(|| {
            let mut router = router();
            for i in 0..5_000u32 {
                let now = Duration::from_millis(u64::from(i) * 5);
                frame(
                    &mut router,
                    now,
                    mac(2),
                    &[BatmanPacketType::Unicast as u8; 64],
                );
            }
        });
        assert!(raised.is_empty(), "{raised:?}");
    }

    /// The busiest a healthy link gets: every neighbour re-sends every
    /// originator's OGM, as often as the schedule ever allows.
    #[test]
    fn a_crowded_healthy_link_is_not_a_flood() {
        let raised = alarms(|| {
            let mut router = router();
            for second in 0..30u32 {
                for orig in 2..22 {
                    for src in 2..22 {
                        let now = Duration::from_millis(u64::from(second) * 1000);
                        ogm(&mut router, now, mac(src), mac(orig), second + 1);
                    }
                }
            }
        });
        assert!(raised.is_empty(), "{raised:?}");
    }

    fn orig(n: usize) -> Mac {
        Mac([2, 0, 0, 0, (n >> 8) as u8, n as u8])
    }

    #[test]
    fn a_full_routing_table_raises_an_alarm_once_it_evicts() {
        let mut router = router();
        let raised = alarms(|| {
            for n in 0..ORIGINATOR_CAPACITY {
                ogm(&mut router, Duration::from_secs(1), orig(n), orig(n), 1);
            }
        });
        assert!(raised.is_empty(), "full is not yet forgetting: {raised:?}");

        let raised = alarms(|| {
            for n in 0..3 {
                let new = orig(ORIGINATOR_CAPACITY + n);
                ogm(&mut router, Duration::from_secs(2), new, new, 1);
            }
        });
        assert_eq!(raised.len(), 1, "{raised:?}");
        assert_eq!(raised[0].kind, AlarmKind::TableSaturation);
        assert_eq!(raised[0].count, 3);
        assert_eq!(raised[0].detail.as_str(), "table=originators");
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
