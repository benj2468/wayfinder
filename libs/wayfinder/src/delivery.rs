//! Design 46 delivery ledgers.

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
            ledger.stamp(at(0), mac(8), mac(5));
        }
        // Capacity one: this evicts 8, and coming back evicts 9.
        assert_eq!(ledger.stamp(at(1), mac(9), mac(5)).expect("9").seqno, 5);
        assert_eq!(ledger.stamp(at(2), mac(8), mac(5)).expect("8").seqno, 6);
        assert_eq!(ledger.occupancy(), 1);
    }

    #[test]
    fn a_full_source_ledger_evicts_the_least_recently_sent_destination() {
        let mut ledger = source::<2>();
        ledger.stamp(at(0), mac(7), mac(5));
        ledger.stamp(at(10), mac(8), mac(5));
        ledger.stamp(at(20), mac(7), mac(5));
        ledger.stamp(at(30), mac(9), mac(5));
        let mut dests: std::vec::Vec<_> = ledger.first_hops(at(30)).map(|r| r.dest).collect();
        dests.sort_by_key(|m| m.0);
        assert_eq!(dests, [mac(7), mac(9)]);
    }

    #[test]
    fn clearing_empties_the_rows_and_reuses_no_seqno() {
        let mut ledger = source::<2>();
        for _ in 0..3 {
            ledger.stamp(at(0), mac(8), mac(5));
        }
        ledger.stamp(at(0), mac(9), mac(5));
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
            ledger.stamp(at(i), mac(9), mac(5));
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
    fn a_replayed_report_changes_nothing() {
        let mut ledger = source::<1>();
        for i in 0..8 {
            ledger.stamp(at(i), mac(9), mac(5));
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
        ledger.stamp(at(0), mac(9), mac(5));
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
            ledger.stamp(at(0), mac(9), mac(5));
        }
        ledger.clear();
        ledger.stamp(at(1), mac(9), mac(5));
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
        // Eight sends 100 ms apart: period 2 s, so the timeout is 5 s.
        for i in 0..8 {
            ledger.stamp(at(i * 100), mac(9), mac(5));
        }
        assert_eq!(ledger.next_deadline(at(700)), Some(at(5_000)));
        ledger.poll(at(5_699));
        assert_eq!(only(&ledger, 5_699).judged, 0);
        ledger.poll(at(5_700));
        let row = only(&ledger, 5_700);
        assert_eq!((row.judged, row.delivered), (8, 0));
        assert_eq!(ledger.next_deadline(at(5_700)), None);
    }

    #[test]
    fn a_seqno_that_leaves_the_ring_unjudged_is_lost() {
        let mut ledger = source::<1>();
        for i in 0..64 {
            ledger.stamp(at(i), mac(9), mac(5));
        }
        assert_eq!(only(&ledger, 64).judged, 0);
        ledger.stamp(at(64), mac(9), mac(5));
        assert_eq!(only(&ledger, 64).judged, 1);
    }

    /// The running total answers "how many arrived", which a late report can
    /// still correct. The ratio judges each seqno once and does not move.
    #[test]
    fn a_late_report_corrects_the_total_but_not_the_ratio() {
        let mut ledger = source::<1>();
        for i in 0..8 {
            ledger.stamp(at(i), mac(9), mac(5));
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
            ledger.stamp(at(0), mac(9), mac(5 + i % 2));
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
            ledger.stamp(at(i as u64), mac(9), mac(hop));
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
            ledger.stamp(at(i), mac(9), mac(5));
        }
        ledger.poll(at(10_000));
        let lost_at = |now| 255 - only(&ledger, now).ratio.expect("judged");
        assert_eq!(lost_at(10_000), 191);
        assert!(lost_at(70_000).abs_diff(96) <= 1);
        assert!(lost_at(130_000).abs_diff(48) <= 1);
        assert_eq!(lost_at(3_600_000), 0);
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

    /// Design 46 §3.4: at 10 pkt/s a dropper shows within about 6.5 s, at
    /// 1 pkt/s within about 24 s.
    #[test]
    fn a_dropper_pulls_the_ratio_under_half_in_the_time_the_design_says() {
        for (gap_ms, onset, budget_ms) in [(100, 200, 7_000), (1_000, 40, 26_000)] {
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
            ledger
                .count(at(0), mac(1), EPOCH, seq)
                .expect("counted");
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
        assert_eq!(ledger.next_deadline(at(2_000)), None);
        assert_eq!(ledger.next_report(at(60_000)), None);
        // A duplicate is not news.
        ledger.count(at(60_000), mac(1), EPOCH, 3).expect("known");
        assert_eq!(ledger.next_deadline(at(60_000)), None);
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
            ledger
                .count(at(0), mac(1), EPOCH, seq)
                .expect("counted");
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
            let stamp = source
                .stamp(at(now), dest, mac(rand(6) as u8))
                .expect("stamp");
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
