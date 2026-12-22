//! Listen before talk, with acknowledgements and retries (design 56).
//!
//! Port of `Csma` and `Simulation._await_channel` (`sim/src/wayfinder_sim/`'s
//! `medium.py` and `scenario.py`): a change to one is a change to the pair.
//! Router-free and clock-free, like the `radio` module: the engine asks
//! when a countdown would end, and asks again then whether it really did.

use serde::Deserialize;
use serde::Serialize;

/// The most attempts double the window, which reaches any `cw_max` here.
const MAX_DOUBLINGS: u32 = 16;

/// Which radio's rules a scenario's nodes follow before they talk: the file's
/// `radio.csma`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CsmaPreset {
    /// 802.11a at 6 Mb/s (`medium.py`'s `WIFI_6M`). Pair it with a
    /// `bitrate_bps` of 6e6.
    #[serde(rename = "wifi-6m")]
    Wifi6m,
    /// ESP-NOW at its default 1 Mb/s (`medium.py`'s `ESP_NOW`, whose attempt
    /// limit and thresholds are assumed). Pair it with a `bitrate_bps` of 1e6.
    #[serde(rename = "esp-now")]
    EspNow,
}

impl CsmaPreset {
    /// The numbers behind the name.
    pub(crate) fn rules(self) -> Csma {
        match self {
            Self::Wifi6m => Csma {
                sifs_us: 16,
                slot_us: 9,
                cw_min: 15,
                cw_max: 1023,
                ack_us: 44,
                attempts: 7,
                sense_dbm: -82.0,
                energy_dbm: -62.0,
            },
            Self::EspNow => Csma {
                sifs_us: 10,
                slot_us: 20,
                cw_min: 31,
                cw_max: 1023,
                ack_us: 304,
                attempts: 7,
                sense_dbm: -82.0,
                energy_dbm: -62.0,
            },
        }
    }
}

/// One radio's rules. Field for field `medium.py`'s `Csma`, which documents
/// them, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Csma {
    pub(crate) sifs_us: u64,
    pub(crate) slot_us: u64,
    pub(crate) cw_min: u32,
    pub(crate) cw_max: u32,
    pub(crate) ack_us: u64,
    pub(crate) attempts: u32,
    pub(crate) sense_dbm: f64,
    pub(crate) energy_dbm: f64,
}

impl Csma {
    /// How long the channel must be quiet before a countdown runs.
    pub(crate) fn difs_us(&self) -> u64 {
        self.sifs_us + 2 * self.slot_us
    }

    /// The time after a frame that belongs to its ACK.
    pub(crate) fn ack_room_us(&self) -> u64 {
        self.sifs_us + self.ack_us
    }

    /// How long after its frame a sender waits for the ACK.
    pub(crate) fn ack_timeout_us(&self) -> u64 {
        self.ack_room_us() + self.slot_us
    }

    /// The most slots a frame that has failed `failed` times may draw.
    pub(crate) fn window(&self, failed: u32) -> u32 {
        (self.cw_min + 1)
            .saturating_mul(1 << failed.min(MAX_DOUBLINGS))
            .saturating_sub(1)
            .min(self.cw_max)
    }

    /// Whole slots, at most `left`, counted over `idle_us` of quiet once its
    /// DIFS is taken off.
    fn counted(&self, idle_us: u64, left: u32) -> u32 {
        let slots = idle_us.saturating_sub(self.difs_us()) / self.slot_us;
        u32::try_from(slots).unwrap_or(u32::MAX).min(left)
    }
}

/// Whether `frame` is addressed to one radio, not to a group, so that somebody
/// owes an ACK for it.
pub(crate) fn wants_ack(frame: &[u8]) -> bool {
    frame.len() >= 6 && frame[0] & 1 == 0
}

/// What a radio makes of its countdown at the moment it should have ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The channel stayed quiet: send now.
    Send,
    /// It did not. Ask again at this time.
    AskAt(u64),
}

/// One radio waiting for its turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Countdown {
    /// Slots still to count.
    left: u32,
    /// Since when the channel has been quiet.
    pub(crate) quiet_us: u64,
}

impl Countdown {
    /// A countdown of `slots` from `now_us`, on a radio that has sensed `busy`
    /// so far. Returns it with the time it would end.
    pub(crate) fn start(rules: &Csma, now_us: u64, slots: u32, busy: &[(u64, u64)]) -> (Self, u64) {
        let mut countdown = Self {
            left: slots,
            quiet_us: now_us,
        };
        let end_us = countdown.resume(rules, busy);
        (countdown, end_us)
    }

    /// Move past whatever is on the air at `quiet_us`, and say when the slots
    /// left would then have been counted.
    fn resume(&mut self, rules: &Csma, busy: &[(u64, u64)]) -> u64 {
        while let Some(end_us) = busy
            .iter()
            .filter(|&&(s, e)| s <= self.quiet_us && self.quiet_us < e)
            .map(|&(_, e)| e)
            .max()
        {
            self.quiet_us = end_us;
        }
        self.quiet_us + rules.difs_us() + u64::from(self.left) * rules.slot_us
    }

    /// Judge the countdown at `now_us`, the end last returned for it.
    ///
    /// `busy` is what the radio has sensed since; `noisy_us(start, end)` is how
    /// long jamming above the energy threshold lasted in that window. The slots
    /// counted before an interruption are kept. A signal that starts less than
    /// half a slot before the end is too late to notice, which is how two
    /// radios that draw the same slot still collide.
    pub(crate) fn judge(
        &mut self,
        rules: &Csma,
        now_us: u64,
        poll_us: u64,
        busy: &[(u64, u64)],
        noisy_us: impl Fn(u64, u64) -> u64,
    ) -> Verdict {
        let cut_us = busy
            .iter()
            .filter(|&&(s, e)| e > self.quiet_us && 2 * now_us.saturating_sub(s) > rules.slot_us)
            .map(|&(s, _)| s)
            .min();
        if let Some(cut_us) = cut_us {
            // One already on the air when the quiet was last judged is news too:
            // nothing was counted since.
            let cut_us = cut_us.max(self.quiet_us);
            self.left -= rules.counted(cut_us - self.quiet_us, self.left);
            self.quiet_us = cut_us;
            return Verdict::AskAt(self.resume(rules, busy));
        }
        let window_us = now_us.saturating_sub(self.quiet_us);
        let noisy_us = noisy_us(self.quiet_us, now_us);
        if noisy_us > 0 {
            self.left -= rules.counted(window_us.saturating_sub(noisy_us), self.left);
            self.quiet_us = now_us + poll_us;
            return Verdict::AskAt(self.resume(rules, busy));
        }
        Verdict::Send
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIFI: fn() -> Csma = || CsmaPreset::Wifi6m.rules();
    const POLL: u64 = 1000;

    fn quiet(_: u64, _: u64) -> u64 {
        0
    }

    #[test]
    fn the_window_doubles_up_to_its_limit() {
        let windows: Vec<u32> = (0..8).map(|failed| WIFI().window(failed)).collect();
        assert_eq!(windows, [15, 31, 63, 127, 255, 511, 1023, 1023]);
    }

    #[test]
    fn a_quiet_channel_costs_difs_and_the_slots_drawn() {
        let (mut c, end) = Countdown::start(&WIFI(), 1000, 3, &[]);
        assert_eq!(end, 1000 + 34 + 27);
        assert_eq!(c.judge(&WIFI(), end, POLL, &[], quiet), Verdict::Send);
    }

    #[test]
    fn it_starts_after_what_is_already_on_the_air() {
        // The second frame starts before the first ends.
        let busy = [(900, 1200), (1100, 1500)];
        let (_, end) = Countdown::start(&WIFI(), 1000, 0, &busy);
        assert_eq!(end, 1500 + 34);
    }

    #[test]
    fn an_interruption_keeps_the_slots_already_counted() {
        let (mut c, end) = Countdown::start(&WIFI(), 0, 10, &[]);
        assert_eq!(end, 34 + 90);
        // Four whole slots and a bit after DIFS.
        let busy = [(34 + 40, 300)];
        assert_eq!(
            c.judge(&WIFI(), end, POLL, &busy, quiet),
            Verdict::AskAt(300 + 34 + 6 * 9)
        );
    }

    #[test]
    fn a_signal_in_the_last_half_slot_goes_unnoticed() {
        let (mut c, end) = Countdown::start(&WIFI(), 0, 2, &[]);
        assert_eq!(
            c.judge(&WIFI(), end, POLL, &[(end - 4, 900)], quiet),
            Verdict::Send
        );
        assert_ne!(
            c.judge(&WIFI(), end, POLL, &[(end - 5, 900)], quiet),
            Verdict::Send
        );
    }

    #[test]
    fn noise_holds_it_back_and_quiet_between_bursts_still_counts() {
        let (mut c, end) = Countdown::start(&WIFI(), 0, 10, &[]);
        // Noise throughout: nothing counted, ask again after the poll.
        assert_eq!(
            c.judge(&WIFI(), end, POLL, &[], |s, e| e - s),
            Verdict::AskAt(end + POLL + 34 + 90)
        );
        // Half of the 124 us: 62 of quiet is DIFS and three slots.
        let now = end + POLL + 34 + 90;
        assert_eq!(
            c.judge(&WIFI(), now, POLL, &[], |_, _| 62),
            Verdict::AskAt(now + POLL + 34 + 7 * 9)
        );
    }

    #[test]
    fn only_a_frame_to_one_radio_wants_an_ack() {
        assert!(wants_ack(&[2, 0, 0, 0, 0, 1, 9]));
        assert!(!wants_ack(&[0xff; 14]));
        assert!(!wants_ack(&[2, 0]));
        assert!(!wants_ack(&[]));
    }
}
